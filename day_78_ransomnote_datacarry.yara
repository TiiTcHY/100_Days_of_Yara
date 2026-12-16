rule ransomnote_datacarry
{
  meta:
    description = "Detects DataCarry ransomware ransom note (R3ADM3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/datacarry"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DataCarry"

  strings:
    $s1 = "datacarry@riseup.net" nocase
    $s2 = "dcarryhaih5oldidg3tbqwnde4lxljytnpvberrwgj2vlvunopd46dad" nocase
    $s3 = "050d1feda2751e807b2a731f1f5fe764910ba9ea8bc46e2643d3180876a5bc953c" nocase

  condition:
    any of them
}
