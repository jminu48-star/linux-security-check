#!/bin/bash
#================================================================
# Linux 보안 취약점 진단 프로그램 (KISA 기준 01~19)
#  - 19개 항목 점검 후 result.txt / report.html 자동 생성
#  - 실행 : sudo bash security_check_19.sh
#================================================================

TXT="result.txt"
HTML="report.html"

PASSWD_FILE="/etc/passwd"
GROUP_FILE="/etc/group"
LOGIN_FILE="/etc/login.defs"
SU_FILE="/etc/pam.d/su"
SHADOW_FILE="/etc/shadow"
PROFILE_FILE="/etc/profile"
HOSTS_FILE="/etc/hosts"
ISSUE_FILE="/etc/issue"

GOOD_CNT=0
BAD_CNT=0
TOTAL=19

html_head() {
cat > $HTML << 'HTMLEOF'
<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<title>시스템 보안 점검 보고서</title>
<style>
body { font-family:'Malgun Gothic','Segoe UI',sans-serif; margin:20px; background:#f4f4f9; }
.report-container { max-width:1000px; margin:auto; background:#fff; padding:20px 40px; box-shadow:0 0 15px rgba(0,0,0,.1); border-radius:8px; }
h1 { text-align:center; color:#1e3a8a; border-bottom:3px solid #1e3a8a; padding-bottom:10px; }
h2 { color:#3b82f6; border-left:5px solid #3b82f6; padding-left:10px; }
pre { background:#e0e7ff; padding:15px; border-radius:4px; overflow-x:auto; white-space:pre-wrap; }
.result-good { color:#10b981; font-weight:bold; }
.result-bad { color:#ef4444; font-weight:bold; background:#fee2e2; padding:2px 5px; border-radius:3px; }
.section { margin-bottom:20px; padding:10px; border:1px solid #d1d5db; border-radius:5px; }
.check-name { font-weight:bold; color:#4b5563; font-size:1.1em; margin-bottom:8px; }
.bad-section { border:2px solid #ef4444; background:#fff5f5; }
.summary { margin-top:30px; padding:15px; background:#eff6ff; border:1px solid #bfdbfe; border-radius:6px; text-align:center; }
</style>
</head>
<body>
<div class="report-container">
<h1>시스템 보안 점검 보고서</h1>
HTMLEOF
echo "<div style=\"text-align:center;color:#6b7280;margin-bottom:20px\">점검대상 : $(hostname) · $(date '+%Y-%m-%d %H:%M')</div>" >> $HTML
echo "<h2>전체 점검 결과 상세</h2>" >> $HTML
}

section() {
	local cls=""; local badge=""
	if [ "$2" = "GOOD" ]; then
		badge="<span class=\"result-good\">GOOD</span>"; GOOD_CNT=$(($GOOD_CNT + 1))
	else
		cls=" bad-section"; badge="<span class=\"result-bad\">BAD</span>"; BAD_CNT=$(($BAD_CNT + 1))
	fi
	echo "<div class=\"section$cls\"><div class=\"check-name\">$1</div>" >> $HTML
	[ -n "$3" ] && echo "<pre>$3</pre>" >> $HTML
	echo "<div>판정 : $badge</div></div>" >> $HTML
}

html_foot() {
	echo "<div class=\"summary\">종합 : 전체 ${TOTAL}항목 · 양호 <span class=\"result-good\">$GOOD_CNT</span> / 취약 <span style=\"color:#ef4444;font-weight:bold\">$BAD_CNT</span></div>" >> $HTML
	echo "</div></body></html>" >> $HTML
}

echo "===== Security Check Result =====" > $TXT
echo "점검대상: $(hostname)  일시: $(date '+%Y-%m-%d %H:%M')" >> $TXT
html_head

# 01 Default ID
TITLE="01. Default ID (불필요 기본계정)"
DATA=$(grep -E "lp:|uucp:|nuucp:" $PASSWD_FILE)
if [ -z "$DATA" ]; then R="GOOD"; DATA="lp, uucp, nuucp not found"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 02 root 권한관리
TITLE="02. root 권한관리 (UID=0 중복)"
DATA=$(awk -F: '$3==0{print $1" -> UID="$3}' $PASSWD_FILE)
if [ $(awk -F: '$3==0' $PASSWD_FILE | wc -l) -eq 1 ]; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 03 passwd 권한
TITLE="03. passwd 파일권한 (644)"
DATA=$(ls -alL $PASSWD_FILE)
if ls -alL $PASSWD_FILE | awk '{print $1}' | grep -q ".....--.--"; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 04 group 권한
TITLE="04. group 파일권한 (644)"
DATA=$(ls -alL $GROUP_FILE)
if ls -alL $GROUP_FILE | awk '{print $1}' | grep -q ".....--.--"; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 05 패스워드 규칙
TITLE="05. 패스워드 규칙"
DATA=$(grep -v '#' $LOGIN_FILE | grep -iE "PASS_MIN_LEN|PASS_MAX_DAYS|PASS_MIN_DAYS")
MAX=$(grep -v '#' $LOGIN_FILE | grep -i "PASS_MAX_DAYS" | awk '{print $2}')
if [ -n "$MAX" ] && [ "$MAX" -le 90 ]; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 06 Shell 제한
TITLE="06. Shell 제한 (시스템계정 쉘)"
DATA=$(awk -F: '$3<1000 && $3!=0 && $7 ~ /(bash|\/sh)$/{print}' $PASSWD_FILE)
if [ $(echo "$DATA" | grep -c '/') -gt 0 ]; then R="BAD"; else R="GOOD"; DATA="시스템 계정 모두 nologin"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 07 SU 제한
TITLE="07. SU 제한 (pam_wheel)"
DATA=$(grep -v '^#' $SU_FILE 2>/dev/null | grep "pam_wheel")
if grep -v '^#' $SU_FILE 2>/dev/null | grep -q "pam_wheel.so.*use_uid"; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 08 shadow 권한
TITLE="08. shadow 파일권한 (400)"
DATA=$(ls -alL $SHADOW_FILE 2>/dev/null)
P=$(stat -c '%a' $SHADOW_FILE 2>/dev/null)
if [ -n "$P" ] && [ "$P" -le 400 ]; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 09 UMASK
TITLE="09. UMASK (022)"
DATA=$(grep -v '#' $PROFILE_FILE | grep -i umask)
[ -z "$DATA" ] && DATA="umask 설정 없음"
if grep -v '#' $PROFILE_FILE | grep -i umask | grep -qE "022|027|077"; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 10 SetUID/SetGID
TITLE="10. SetUID/SetGID 파일"
CNT=$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | wc -l)
if [ "$CNT" -gt 0 ]; then R="BAD"; DATA="SetUID/SetGID 파일 ${CNT}개 (상위 15개):
$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | head -15)"; else R="GOOD"; DATA="없음"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 11 xinetd.conf
TITLE="11. xinetd.conf 권한"
if [ -f /etc/xinetd.conf ]; then
	DATA=$(ls -alL /etc/xinetd.conf)
	if ls -alL /etc/xinetd.conf | awk '{print $1}' | grep -q ".....--.--"; then R="GOOD"; else R="BAD"; fi
else R="GOOD"; DATA="/etc/xinetd.conf not found (xinetd 미사용 · 해당 없음)"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

HOMEDIRS=$(awk -F: '$3>=1000 && $3<65534 {print $6}' $PASSWD_FILE)

# 12 History 파일권한
TITLE="12. History 파일권한 (600)"
R="GOOD"; DATA=""
for d in $HOMEDIRS; do
	for f in .bash_history .sh_history .history; do
		[ -f "$d/$f" ] || continue
		L=$(ls -alL "$d/$f"); DATA="$DATA$L
"
		echo "$L" | awk '{print $1}' | grep -q "...-------" || R="BAD"
	done
done
[ -z "$DATA" ] && DATA="history 파일 없음"
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 13~15 profile/hosts/issue
for item in "13:profile:$PROFILE_FILE" "14:hosts:$HOSTS_FILE" "15:issue:$ISSUE_FILE"; do
	NUM=$(echo $item | cut -d: -f1); NAME=$(echo $item | cut -d: -f2); F=$(echo $item | cut -d: -f3)
	TITLE="$NUM. $NAME 파일권한"
	if [ -f "$F" ]; then
		DATA=$(ls -alL $F)
		if ls -alL $F | awk '{print $1}' | grep -q ".....--.--"; then R="GOOD"; else R="BAD"; fi
	else R="BAD"; DATA="$F not found"; fi
	echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"
done

# 16 홈 디렉터리 권한
TITLE="16. 홈 디렉터리 권한"
R="GOOD"; DATA=""
for d in $HOMEDIRS; do
	[ -d "$d" ] || continue
	L=$(ls -dal "$d"); DATA="$DATA$L
"
	echo "$L" | awk '{print $1}' | grep -q ".....--.--" || R="BAD"
done
[ -z "$DATA" ] && DATA="홈 디렉터리 없음"
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 17 홈 환경변수 파일권한
TITLE="17. 홈 환경변수 파일권한"
R="GOOD"; DATA=""
HFILES=".profile .bashrc .bash_profile .cshrc .login .kshrc .bash_login .exrc .netrc"
for d in $HOMEDIRS; do
	for f in $HFILES; do
		[ -f "$d/$f" ] || continue
		L=$(ls -alL "$d/$f"); DATA="$DATA$L
"
		echo "$L" | awk '{print $1}' | grep -q ".....--.--" || R="BAD"
	done
done
[ -z "$DATA" ] && DATA="환경변수 파일 없음"
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 18 PATH 환경변수
TITLE="18. PATH 환경변수 (. 포함)"
DATA="PATH=$PATH"
if echo $PATH | grep -q "\.:"; then R="BAD"; else R="GOOD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

# 19 Session Timeout
TITLE="19. Session Timeout (TMOUT)"
DATA=$(grep -v '#' $PROFILE_FILE | grep -i TMOUT)
[ -z "$DATA" ] && DATA="TMOUT 설정 없음"
if grep -v '#' $PROFILE_FILE | grep -q "TMOUT"; then R="GOOD"; else R="BAD"; fi
echo "[$TITLE] $R" >> $TXT; section "$TITLE" "$R" "$DATA"

html_foot
echo "" >> $TXT
echo "종합: 전체 ${TOTAL}항목 / GOOD $GOOD_CNT / BAD $BAD_CNT" >> $TXT

echo ""
echo "========== 취약(BAD) 항목 요약 =========="
if [ "$BAD_CNT" -gt 0 ]; then grep "] BAD" $TXT; else echo "취약 항목 없음 - 전부 양호"; fi
echo ""
echo "=================================================="
echo " 점검 완료 : result.txt / report.html 생성"
echo " 종합 : 전체 ${TOTAL}항목 / GOOD $GOOD_CNT / BAD $BAD_CNT"
echo "=================================================="
