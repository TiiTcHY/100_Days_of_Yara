rule ransomnote_wa
{
  meta:
    description = "Detects WA ransomware ransom note (README_<ext>.txt); generic wording, onion address is the main anchor"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/wa"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "WA"

  strings:
    $s1 = "weepangrbqjfsxd2noz4bmolztnqsma3vw4c6qfnbfusadzd2m26emqd" nocase
    $s2 = "you must visit our secure communication portal" nocase
    $s3 = "Use your unique ID to contact us" nocase
    $s4 = "=== ALL YOUR FILES HAVE BEEN ENCRYPTED ===" nocase

  condition:
    $s1 or 3 of ($s*)
}
