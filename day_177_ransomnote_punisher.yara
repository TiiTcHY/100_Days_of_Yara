rule ransomnote_punisher
{
  meta:
    description = "Detects Punisher ransomware ransom note (README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/punisher"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Punisher"

  strings:
    $s1 = "--= System Security Notice =--" nocase
    $s2 = "military-grade encryption" nocase
    $s3 = "jh3zjsqgqk5woyuls7dxgdtorcycjx3i3sgdqpwdbiizunb5vbmppiid.onion" nocase
    $s4 = "To contact our support team:" nocase
    $s5 = "Use your unique ticket ID for authentication" nocase

  condition:
    3 of them
}
