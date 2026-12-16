rule ransomnote_exitium
{
  meta:
    description = "Detects Exitium ransomware ransom note (YOU ARE UNDER ATTACK.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/exitium"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Exitium"

  strings:
    $s1 = "encrypted by Exitium ransomware" nocase
    $s2 = "0932023CDBDC780B80B4772D22975C9AAD6D1A5921AA4C746C9E4851A307DE1888A6F56FDFBE" nocase
    $s3 = "m3ksukzn2glzfdvlusohril7n3iyk4z4fudf6mm22lwhpbpt5aiee5qd.onion" nocase
    $s4 = "CONTACT US WITHIN 168 HOURS OR YOUR FILES WILL STAY ENCRYPTED FOREVER" nocase

  condition:
    2 of ($s*)
}
