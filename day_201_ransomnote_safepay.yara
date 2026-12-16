rule ransomnote_safepay
{
  meta:
    description = "Detects SafePay ransomware ransom note (readme_safepay.txt, readme_safepay_ascii.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/safepay"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "SafePay"

  strings:
    $a1 = "attacked by SafePay team" nocase ascii wide
    $a2 = "tonsite://safepay.ton" nocase ascii wide
    $a3 = "We ve spent the time analyzing your data" nocase ascii wide
    $a4 = "treat this situation as simply as a paid training session" nocase ascii wide

  condition:
    2 of ($a*)
}
