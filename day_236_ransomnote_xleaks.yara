rule ransomnote_xleaks
{
  meta:
    description = "Detects xLeaks ransomware ransom note (Decryption Instructions.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/xleaks"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "xLeaks"

  strings:
    $s1 = "---------- xLeaks Ransomware ----------" nocase
    $s2 = "fqb6joilbbd26d574bfaycnw6tkfqeqgkjnsikmu2eixkj746dqvvgqd" nocase
    $s3 = "We'll respond within 1 hour" nocase
    $s4 = "Our Offer – A Smart Resolution" nocase
    $s5 = "Full archive published on darknet" nocase

  condition:
    2 of ($s*)
}
