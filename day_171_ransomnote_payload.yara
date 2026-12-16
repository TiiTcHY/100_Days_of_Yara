rule ransomnote_payload
{
  meta:
    description = "Detects Payload ransomware ransom note (RECOVER_payload.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/payload"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Payload"

  strings:
    $s1 = "Welcome to Payload!" nocase
    $s2 = "payloadrz5yw227brtbvdqpnlhq3rdcdekdnn3rgucbcdeawq2v6vuyd" nocase
    $s3 = "payloadynyvabjacbun4uwhmxc7yvdzorycslzmnleguxjn7glahsvqd" nocase
    $s4 = "our luxurious blog" nocase

  condition:
    2 of ($s*)
}
