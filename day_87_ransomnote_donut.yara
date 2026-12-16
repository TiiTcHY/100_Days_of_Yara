rule ransomnote_donut
{
  meta:
    description = "Detects Donut ransomware ransom note (d0nut.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/donut"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Donut"

  strings:
    $s1 = "All files are encrypted with Integrated Encryption Scheme." nocase
    $s2 = "After infection, you have 96 hours to declare decryption." nocase
    $s3 = "qkbbaxiuqqcqb5nox4np4qjcniy2q6m7yeluvj7n5i5dn7pgpcwxwfid.onion" nocase
    $s4 = "THIS IS ESPECIALLY RELATED TO ESXI" nocase
    $s5 = "our embeded APP (Windows version only for now)" nocase

  condition:
    2 of ($s*)
}
