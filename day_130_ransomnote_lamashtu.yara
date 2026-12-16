rule ransomnote_lamashtu
{
  meta:
    description = "Detects Lamashtu ransomware ransom note (WHAT_HAPPENED.readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lamashtu"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Lamashtu"

  strings:
    $s1 = "7jhbjbyb3zp5ziqqn6kikfrgyjapd4wusseuu753ddknr37apqrxnpid" nocase
    $s2 = "lamashtux5j74mcm7lwwgn5yrvuwtrpxjoyendif3v3hrztjesfoyayd" nocase
    $s3 = "Here is our blog with files of victims who refused to pay" nocase
    $s4 = "Our price << regulatory fines + lawsuits + reputation loss" nocase
    $s5 = "Resolve this privately. No regulators, no lawsuits, no headlines." nocase

  condition:
    2 of ($s*)
}
