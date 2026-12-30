# Sysruna / kaged

엄격한 `argv` 가드레일, 리소스 제한 및 시크릿 마스킹 영수증을 제공하는 Fail-Closed 격리 실행기(`:8792`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/kaged?lang=ko)

## 핵심 기능
- Fail-Closed `argv` 명령 실행 및 시크릿 마스킹 완료 영수증 발급
- `gVisor (runsc)` 및 내부망 이그레스 허용목록 프로파일 지원
- DNS 고정(DNS-pinning) SSRF 정책 검증기(`/v1/egress/check`)

## 빠른 시작
```bash
git clone https://github.com/Sysruna/kaged.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
