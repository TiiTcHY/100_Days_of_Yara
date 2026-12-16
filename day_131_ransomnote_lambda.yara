rule ransomnote_lambda
{
  meta:
    description = "Detects Lambda ransomware ransom note (LAMBDA_README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lambda"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Lambda"

  strings:
    $s1 = "[[=== Lambda Ransomware ===]]" nocase
    $s2 = "nn5ua7gc7jkllpoztymtfcu64yjm7znlsriq3a6v5kw7l6jvirnczyyd" nocase

  condition:
    any of ($s1, $s2)
}
