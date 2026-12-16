rule ransomnote_rhysida
{
  meta:
    description = "Detects Rhysida ransomware ransom note (CriticalBreachDetected.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/rhysida"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Rhysida"

  strings:
    $s1 = "Critical Breach Detected - Immediate Response Required" nocase
    $s2 = "automated alert from cybersecurity team Rhysida" nocase
    $s3 = "rhysidafohrhyy2aszi7bm32tnjat5xri65fopcxkdfxhi4tidsg7cad.onion" nocase
    $s4 = "Our team has developed a unique key, specifically designed to restore your digital security" nocase

  condition:
    2 of them
}
