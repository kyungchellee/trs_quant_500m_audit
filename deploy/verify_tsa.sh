#!/usr/bin/env bash
# ==============================================================================
# [deploy/verify_tsa.sh]
# TRS-Hybrid RFC 3161 공인 타임스탬프(.tsr) 및 해시 체인(audit_ledger.csv) 검증 스크립트.
# 사용법:
#   bash deploy/verify_tsa.sh notarization_2026-12-21.json notarization_2026-12-21.tsr
#   bash deploy/verify_tsa.sh   # 인자 생략 시 최신 notarization_*.json / .tsr 및 해시 체인 검증
# ==============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${REPO_DIR}/.tsa_certs"
CACERT="${CERT_DIR}/cacert.pem"
TSACERT="${CERT_DIR}/tsa.crt"

JSON_FILE="${1:-}"
TSR_FILE="${2:-}"

if [[ -z "$JSON_FILE" ]]; then
  JSON_FILE="$(ls -1 "${REPO_DIR}"/notarization_*.json 2>/dev/null | sort | tail -n 1 || true)"
fi
if [[ -z "$TSR_FILE" && -n "$JSON_FILE" ]]; then
  TSR_FILE="${JSON_FILE%.json}.tsr"
fi

echo "======================================================================"
echo "🔐 TRS-Hybrid 공증 무결성 검증 (Hash Chain + RFC 3161 FreeTSA)"
echo "======================================================================"

# 1. audit_ledger.csv 해시 체인 연속성 및 변조 탐지
if [[ -f "${REPO_DIR}/audit_ledger.csv" ]]; then
  echo "[1/2] audit_ledger.csv 해시 체인 검증 중..."
  python3 - "${REPO_DIR}/audit_ledger.csv" <<'PY'
import csv, hashlib, json, sys
from pathlib import Path

CORE = (
    "date_kst", "model_version", "total_equity_krw", "cash_krw", "cash_ratio_pct",
    "daily_return_pct", "cum_return_pct", "mdd_pct", "standby_days", "db_sha256", "notarized_at_utc",
)
INTS = {"total_equity_krw", "cash_krw", "standby_days"}
FLOATS = {"cash_ratio_pct", "daily_return_pct", "cum_return_pct", "mdd_pct"}

with Path(sys.argv[1]).open("r", encoding="utf-8", newline="") as fh:
    rows = list(csv.DictReader(fh))

prev = "GENESIS"
checked = 0
for idx, r in enumerate(rows, start=1):
    if not r.get("chain_hash"):
        continue
    core = {
        k: (int(float(r[k])) if k in INTS else (float(r[k]) if k in FLOATS else str(r[k])))
        for k in CORE
    }
    p_sha = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    c_hash = hashlib.sha256(f"{prev}|{p_sha}".encode("utf-8")).hexdigest()
    if r.get("prev_chain_hash") != prev or r.get("payload_sha256") != p_sha or r.get("chain_hash") != c_hash:
        print(f"❌ 해시 체인 변조 감지 (row={idx}, date={r.get('date_kst')})")
        sys.exit(1)
    prev = c_hash
    checked += 1
print(f"✅ 해시 체인 검증 통과 ({checked}개 레코드 연속 무결성 확인, 최신={prev[:12]})")
PY
else
  echo "⚠️  audit_ledger.csv 파일이 없어 해시 체인 검증을 건너뜁니다."
fi

# 2. RFC 3161 FreeTSA 서명(.tsr) 검증
echo "[2/2] RFC 3161 타임스탬프(.tsr) 검증 중..."
if [[ -z "$JSON_FILE" || ! -f "$JSON_FILE" ]]; then
  echo "❌ 검증할 notarization JSON 파일이 없습니다: ${JSON_FILE:-<none>}"
  exit 1
fi
if [[ -z "$TSR_FILE" || ! -f "$TSR_FILE" ]]; then
  echo "⚠️  서명 파일(.tsr)이 없습니다 (tsa_status=PENDING_RETRY 가능): ${TSR_FILE:-<none>}"
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "❌ openssl 명령어를 찾을 수 없습니다."
  exit 1
fi

mkdir -p "$CERT_DIR"
if [[ ! -f "$CACERT" ]]; then
  curl -fsSL --max-time 15 "https://freetsa.org/files/cacert.pem" -o "$CACERT"
fi
if [[ ! -f "$TSACERT" ]]; then
  curl -fsSL --max-time 15 "https://freetsa.org/files/tsa.crt" -o "$TSACERT"
fi

openssl ts -verify -data "$JSON_FILE" -in "$TSR_FILE" -CAfile "$CACERT" -untrusted "$TSACERT"
echo "📌 타임스탬프 토큰 상세:"
openssl ts -reply -in "$TSR_FILE" -text | grep -E "Time stamp|Hash Algorithm|Status" || true
echo "✅ RFC 3161 타임스탬프 검증 완료!"
