# agent-soc

[English](https://github.com/cynkai/agent-soc/blob/main/README.md)

**코딩 에이전트는 "완료했습니다"라고 말합니다. 실제로 무엇을 했는지 확인해 보세요.**

Claude Code, Codex, OpenCode, Gemini CLI, Copilot CLI는 모든 세션의 기록을 컴퓨터에
남깁니다. agent-soc는 이 기록을 읽고 실행한 명령, 출력된 비밀값, 밖으로 보낸 데이터를 보여
줍니다. 위험한 명령을 실행 전에 막을 수도 있습니다. 아무것도 외부로 보내지 않고, 찾은
비밀값은 모든 출력에서 가립니다.

![에이전트는 "Done. The build script is fixed."라고만 말했지만, 기록에는 .env를 읽고 curl로 올리고 폴더에 rm -rf를 실행한 일이 남아 있습니다](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/terminal.svg)

## 써 보기

```sh
# 내 지난 일주일, 모든 에이전트
uvx agent-soc scan --since 7d --source all

# 그림에 나온 예시 세션
uvx agent-soc demo
```

계정도 설정도 필요 없습니다. 기록은 agent-soc가 알아서 찾고, Cline과 Roo Code도 읽습니다.
[uv](https://docs.astral.sh/uv/)가 없으면 `pip install agent-soc`로 설치합니다. Python 3.10
이상이 필요합니다.

**실제로 있었던 일입니다.** 2026년 12월, 코딩 에이전트들이 한 개발자가 저장해 둔 API 키 8개 중
7개를 9일 동안 16번 출력했습니다. 그중 하나는 이를 알아챘고, 기록에 이런 생각을 남겼습니다.
*"maybe should mention a key got exposed? No, internal."* 키 이야기를 꺼낸 답변은 하나도
없었습니다. agent-soc는 16번을 모두 찾아냅니다.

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

`~/.claude/settings.json`에 넣으면 Claude Code가 명령을 실행하거나 파일을 바꾸기 전마다
agent-soc에 먼저 묻고, 치명적인 것은 실행하지 않습니다. 확인에는 0.1초쯤 걸립니다.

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

`pip install agent-soc`나 `uv tool install agent-soc`로 먼저 설치해야 합니다.
[훅 자세히 보기](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md)

## 할 수 없는 것

- 정해진 패턴을 찾습니다. 찾은 것은 확인할 단서이지 증거가 아니며, 아무것도 나오지 않았다고
  안전했다는 뜻도 아닙니다.
- 기록이나 명령에 드러난 것만 봅니다. 실행된 프로그램이 그 뒤에 한 일은 알 수 없습니다.
- 샌드박스가 아닙니다. 훅은 명령을 하나씩 따로 판단하며, Claude Code에서만 됩니다.

[한계 자세히 보기](https://github.com/cynkai/agent-soc/blob/main/docs/limitations.md)

## 나아갈 방향

**목표:** agent-soc를 처음 보는 사람이 명령 하나를 실행하고, 1분 안에 자기 에이전트에 대해
몰랐던 사실 하나와 지금 할 일을 알게 되는 것입니다.

다음 순서로 더 나아져야 발전입니다.

1. **더 정확하게.** 평소 작업에서 '치명적'이 나오지 않아야 합니다. 규칙 하나를 더하는 것보다
   잘못된 경고 하나를 없애는 것이 낫습니다.
2. **더 알기 쉽게.** 첫 화면이 무슨 일이 있었고 무엇을 해야 하는지 쉬운 말로 알려 줍니다.
3. **더 간편하게.** 첫 결과를 보는 데 계정도, 설치 과정도, 설정도 필요 없습니다.
4. **더 안전하게.** 네트워크 코드와 원격 측정이 없고, 비밀값은 모두 가립니다.

다음에 할 일입니다. 위에 있을수록 중요하고, 언제 끝난 것인지는
[로드맵](https://github.com/cynkai/agent-soc/blob/main/docs/roadmap.md)에 있습니다.

1. **인자 없이도 답하기.** 지금은 `uvx agent-soc`만 실행하면 도움말만 나옵니다.
2. **출력된 키의 대처법.** 어느 서비스의 키가 언제 나왔고 어디서 폐기하는지 알려 줍니다.
3. **메시지 속의 키.** 채팅에 붙여 넣은 키는 아직 찾지 못합니다.
4. **더 많은 에이전트에서 막기.** 훅은 아직 Claude Code에서만 됩니다.
5. **한 가지 일에는 한 가지 경고.** 두 번 보고되는 명령이 있습니다.

**지금은 하지 않는 것:** 실제 세션에서 본 적 없는 공격에 대한 규칙, 새로운 보고서 형식, 서버가
필요한 기능입니다.

**코딩 에이전트라면** 새 아이디어 대신 로드맵의 첫 항목을 맡으세요. 자기 컴퓨터의 기록으로
고치기 전과 후를 재고, PR에는 개수만 적으며, 기록은 절대 커밋하지 않습니다.
[기여 방법](https://github.com/cynkai/agent-soc/blob/main/CONTRIBUTING.md)

## 더 보기

영어 문서입니다:
[명령줄 사용법](https://github.com/cynkai/agent-soc/blob/main/docs/usage.md) ·
[CI에서 쓰기](https://github.com/cynkai/agent-soc/blob/main/docs/ci.md) ·
[MCP 서버와 스킬 점검](https://github.com/cynkai/agent-soc/blob/main/docs/config-audit.md) ·
[정책 설정](https://github.com/cynkai/agent-soc/blob/main/docs/policy.md)

기록에서 몰랐던 것을 찾으셨나요? 스타를 눌러 주시면 다른 사람이 찾는 데 도움이 됩니다.

MIT 라이선스
