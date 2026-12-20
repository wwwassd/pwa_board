게시판 PostgreSQL 보안 개선 버전
================================

포함 기능
- PostgreSQL 연결 (Render의 DATABASE_URL 사용)
- 댓글 목록 조회 및 로그인 사용자의 댓글 작성
- 본인이 작성한 댓글 삭제 (서버에서 소유권 확인)
- PBKDF2-HMAC-SHA256 비밀번호 해시 (310,000회)
- 세션 토큰 원문 대신 SHA-256 해시 저장, 7일 만료
- 로그인/회원가입 요청 제한 (프로세스 단위, IP 기준)
- 입력 길이/형식 검증 및 요청 본문 크기 제한
- SQL 매개변수 바인딩
- 사용자에게 내부 예외/DB 세부정보를 노출하지 않는 오류 처리
- 기본 보안 응답 헤더와 안전한 DOM 텍스트 출력

배포
1. GitHub 저장소의 pwa_board_starter/app.py 와 index.html을 이 ZIP의 파일로 교체합니다.
2. requirements.txt는 psycopg[binary]>=3.2.10,<4.0 로 교체합니다.
3. Render의 Root Directory는 pwa_board_starter, Build Command는 pip install -r requirements.txt,
   Start Command는 python app.py 로 유지합니다.
4. Render Environment에 DATABASE_URL이 설정되어 있는지 확인합니다. 값은 GitHub/채팅에 올리지 않습니다.
5. GitHub에 커밋하면 Render 자동 배포를 기다립니다.

중요한 보안 안내
- 기존 로그인 세션은 토큰 저장 방식이 바뀌므로 모두 로그아웃됩니다. 다시 로그인하세요.
- 기존 PostgreSQL의 users/posts/comments 데이터는 삭제하지 않습니다. 테이블에 expires_at 컬럼만 추가됩니다.
- 비밀번호는 서버에서 PBKDF2로 해시됩니다. 원문 비밀번호는 저장하지 않습니다.
- 요청 제한은 Render 인스턴스 프로세스 메모리 기반의 기본 방어입니다. 인스턴스가 여러 개일 때 공유되지 않으므로,
  실제 대규모 서비스에는 Redis/WAF 등 외부 제한과 모니터링이 필요합니다.
- 이 프로젝트는 학습용 기본 보안 개선이며, 전문 보안 감사나 완전한 상용 서비스 보증이 아닙니다.
- Render 로그에 DATABASE_URL, 비밀번호, 인증 토큰을 출력하지 마세요.
