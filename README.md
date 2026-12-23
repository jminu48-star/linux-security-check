# Linux 보안 취약점 진단 스크립트 (KISA 기준 01~19)

> 리눅스(CentOS) 시스템의 보안 취약점 **19개 항목을 자동 점검**하고, 텍스트 결과와 HTML 보고서를 생성하는 Bash 진단 도구입니다.
> 건양대학교 스마트보안학과 · 취약점 진단 실무 과제.

---

## 📌 개요

KISA 주요정보통신기반시설 기술적 취약점 분석·평가 기준을 참고하여, 리눅스 **계정관리 + 파일시스템** 보안 항목을 셸 스크립트로 자동 진단합니다.

- 명령 한 줄로 **01~19 전 항목 점검**
- 결과를 **GOOD / BAD**로 판정하고 **취약 항목 요약** 출력
- `result.txt`(텍스트) + `report.html`(디자인 보고서) 자동 생성

```bash
sudo bash security_check_19.sh
```

---

## 🧪 점검 항목 (19종)

| # | 항목 | 기준 |
|---|---|---|
| 01 | Default 계정 | 불필요 기본계정(lp/uucp/nuucp) 제거 |
| 02 | root 권한 관리 | UID 0 계정이 root 외 존재하지 않음 |
| 03 | passwd 파일 권한 | /etc/passwd 644 이하 |
| 04 | group 파일 권한 | /etc/group 644 이하 |
| 05 | 패스워드 규칙 | 최소길이 8↑ / 최대사용 70↓ / 최소사용 1↑ |
| 06 | Shell 제한 | 불필요 계정 shell = nologin |
| 07 | SU 제한 | pam_wheel.so use_uid 설정 |
| 08 | Shadow 파일 권한 | /etc/shadow 400 이하 |
| 09 | UMASK | 022 설정 |
| 10 | SetUID/SetGID | 불필요 SetUID/SetGID 파일 점검 |
| 11 | xinetd.conf 권한 | 타 사용자 쓰기 제거 (미설치 시 해당 없음) |
| 12 | History 파일 권한 | 홈 history 파일 600 |
| 13 | profile 파일 권한 | /etc/profile 타 사용자 쓰기 제거 |
| 14 | hosts 파일 권한 | /etc/hosts 타 사용자 쓰기 제거 |
| 15 | issue 파일 권한 | /etc/issue 타 사용자 쓰기 제거 |
| 16 | 홈 디렉터리 권한 | 타 사용자 쓰기 제거 |
| 17 | 홈 환경변수 파일 권한 | .profile/.bashrc 등 타 사용자 쓰기 제거 |
| 18 | PATH 환경변수 | PATH에 현재 디렉터리(`.`) 미포함 |
| 19 | Session Timeout | /etc/profile에 TMOUT 설정 |

---

## 🚀 사용 방법

### 1) 바로 실행
```bash
sudo bash security_check_19.sh
```

### 2) 원격에서 내려받아 실행
```bash
wget "<Gist raw 주소>" -O security_check_19.sh
sudo bash security_check_19.sh
```

실행 후:
- 터미널에 **취약(BAD) 항목 요약** + 전체 GOOD/BAD 개수 출력
- 같은 폴더에 `result.txt`, `report.html` 생성 (브라우저로 열면 항목별 GOOD/BAD + 증거)

> `sudo` 필요: shadow·홈 디렉터리 등 root 권한이 있어야 읽히는 항목이 있음.

---

## 📂 구성

| 파일 | 설명 |
|---|---|
| `security_check_19.sh` | 통합 진단 스크립트 (01~19, result.txt + report.html 생성) |
| `01~19 개별 스크립트` | 항목별 단일 점검 스크립트 (학습·제출용) |
| `report.html` | 디자인 적용 HTML 보고서 (GOOD 초록 / BAD 빨강) |
| `사용설명서` | 실행 방법 문서 |

---

## 🧩 판정 로직 예시

```bash
# 파일 권한 — 타 사용자 쓰기권한 제거 여부
if ls -alL /etc/profile | awk '{print $1}' | grep -q ".....--.--"; then
    echo "GOOD"   # 그룹·타인 쓰기 없음
else
    echo "BAD"
fi
```

- 644 파일 : 타인 쓰기(9번째 자리)만 확인
- 600(history·xinetd) : 소유자 외 전부 `-` 확인
- 400(shadow) : 소유자 읽기만 확인

---

## 👤 작성자

**정민우** · 건양대학교 스마트보안학과
취약점 진단 실무(2026) 과제
