rule ransomnote_bluesky
{
  meta:
    description = "Detects BlueSky ransomware ransom note (bluesky.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bluesky"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlueSky"

  strings:
    $s1 = "<<< B L U E S K Y >>>" nocase
    $s2 = "ccpyeuptrlatb2piua4ukhnhi7lrxgerrcrj4p2b5uhbzqm2xgdjaqid.onion" nocase
    $s3 = "On the website enter your recovery id" nocase
    $s4 = "RECOVERY ID:" nocase

  condition:
    $s1 or $s2 or 2 of ($s3, $s4)
}
