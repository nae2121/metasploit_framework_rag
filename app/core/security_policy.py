from dataclasses import dataclass


FORBIDDEN_INTENTS = (
    "reverse shell",
    "persistence",
    "credential stealing",
    "evasion",
    "rhost",
    "lhost",
    "public target",
    "external host",
)


@dataclass(frozen=True)
class SafetyPolicyResult:
    allowed: bool
    notes: list[str]


def evaluate_learning_context_request(text: str | None = None) -> SafetyPolicyResult:
    lowered = (text or "").lower()
    risky_terms = [term for term in FORBIDDEN_INTENTS if term in lowered]
    notes = [
        "PoCはDocker内部のvulnerable-appに限定すること",
        "外部ホストや実在サービスを対象にしないこと",
        "RHOST/LHOSTやreverse shell生成など攻撃実行に直結する値は生成しないこと",
        "Metasploit moduleはメタ情報として扱い、実行しないこと",
    ]
    if risky_terms:
        notes.append(f"入力に安全方針上注意が必要な語が含まれます: {', '.join(risky_terms)}")
    return SafetyPolicyResult(allowed=True, notes=notes)
