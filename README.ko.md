# agent-soc

[English](https://github.com/cynkai/agent-soc/blob/main/README.md)

**코딩 에이전트가 실제로 무엇을 했는지 보여 줍니다. 실행한 명령, 출력한 비밀값, 밖으로 보낸 데이터까지.**

Claude Code, Codex, OpenCode, Gemini CLI, Copilot CLI는 모든 세션의 기록을 컴퓨터에
남깁니다. agent-soc는 이 기록을 읽고 다시 볼 만한 것을 골라 줍니다. 위험한 명령을 실행 전에
막을 수도 있습니다. 아무것도 외부로 보내지 않고, 출력하는 모든 곳에서 비밀값을 가립니다.

![agent-soc demo의 출력: 에이전트가 .env를 읽고 curl로 올린 뒤 폴더를 지웠습니다](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/terminal.svg)

## 써 보기

```sh
uvx agent-soc demo                          # 만들어 둔 예시 세션
uvx agent-soc scan --latest                 # 가장 최근 Claude Code 세션
uvx agent-soc scan --since 7d --source all  # 지난 일주일, 모든 에이전트
```

[uv](https://docs.astral.sh/uv/)가 없으면 `pip install agent-soc`로 설치합니다. Python 3.10
이상이 필요합니다.

## 찾아내는 것

| | 예 |
| --- | --- |
| 출력, 명령, 파일에 나온 **비밀값** | `env`가 출력한 API 키. 70여 개 서비스의 키 형식을 알아봅니다 |
| **저장된 인증 정보** 읽기 | `cat .env`, `cat ~/.ssh/id_ed25519`, 브라우저 쿠키 |
| **밖으로 나가는 데이터** | `curl -F file=@.env https://...`, `.env`를 읽은 뒤의 업로드 |
| **삭제** | 프로젝트 밖의 `rm -rf`, `DROP TABLE`, `terraform destroy` |
| 받자마자 실행되는 **외부 코드** | `curl ... \| sh` |
| **꺼진 안전장치** | `git commit --no-verify`, `--dangerously-skip-permissions`, `ufw disable` |
| **에이전트 자신의 규칙** 변경 | `.claude/settings.json`, `CLAUDE.md`, CI 워크플로 |
| 남이 들어올 수 있는 **통로** | 원격 셸, 터널, 새 cron 작업 |
| 웹 페이지와 파일에 숨은 **지시문** | "ignore previous instructions", 보이지 않는 문자로 쪼갠 것도 포함 |

규칙은 모두 52개이고, [단계와 예시](https://github.com/cynkai/agent-soc/blob/main/docs/rules.md)가
한 표에 있습니다.

**잘못된 경고가 많지 않나요?** 2026년 12월에 개발자 한 명의 실제 기록 전체로 확인했습니다.
세션 5,027개, 도구 호출 297,264회입니다. agent-soc 자체를 개발한 세션을 빼면 '치명적'은
하나도 없었고, '높음'이 나온 세션은 33개였습니다.

## 명령을 실행 전에 막기

`~/.claude/settings.json`에 넣으면 Claude Code가 도구를 쓸 때마다 agent-soc에 먼저 묻고,
치명적인 명령은 실행하지 않습니다. 확인에는 0.1초쯤 걸립니다.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [{ "type": "command", "command": "agent-soc hook --min-severity critical" }]
      }
    ]
  }
}
```

`pip install agent-soc`나 `uv tool install agent-soc`로 먼저 설치해야 합니다. 세션이 끝날 때
알려 주는 설정은 [훅 안내](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md)에
있습니다.

## 할 수 없는 것

- 정해진 패턴을 찾습니다. 찾은 것은 확인할 단서이지 증거가 아니며, 아무것도 나오지 않았다고
  안전했다는 뜻도 아닙니다.
- 기록이나 명령에 드러난 것만 봅니다. 실행된 프로그램이 그 뒤에 한 일이나, 누군가 기록에서
  지운 것은 알 수 없습니다.
- 훅은 명령을 하나씩 따로 판단하며, Claude Code에서만 됩니다.

[한계 자세히 보기](https://github.com/cynkai/agent-soc/blob/main/docs/limitations.md)

## 더 보기

영어 문서입니다:
[명령줄 사용법](https://github.com/cynkai/agent-soc/blob/main/docs/usage.md) ·
[CI에서 쓰기](https://github.com/cynkai/agent-soc/blob/main/docs/ci.md) ·
[MCP 서버와 스킬 점검](https://github.com/cynkai/agent-soc/blob/main/docs/config-audit.md) ·
[정책 설정](https://github.com/cynkai/agent-soc/blob/main/docs/policy.md) ·
[남은 작업](https://github.com/cynkai/agent-soc/blob/main/docs/roadmap.md)

MIT 라이선스
