rule ransomnote_valencia
{
  meta:
    description = "Detects Valencia ransomware ransom note (!!!README!!!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/valencia"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Valencia"

  strings:
    $s1 = "| Valencia Ransomware |" nocase
    $s2 = "C:\\Users\\Public\\IDKEY.txt" nocase
    $s3 = "4tpksbx73v5bewqr7kanwmkegyldfq6deir6cpv5zeaxg3mrnsk35eyd" nocase
    $s4 = "The BID is the same for each computer but the IDKEY is unique" nocase
    $s5 = "include the BID for your company" nocase

  condition:
    2 of ($s*)
}
