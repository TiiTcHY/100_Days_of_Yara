rule ransomnote_ransomhub
{
  meta:
    description = "Detects RansomHub ransomware ransom note (readme_<id>.txt variants)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ransomhub"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "RansomHub"

  strings:
    $s1 = "ransomxifxwc5eteopdobynonjctkxxvap77yqifu2emfbecgbqdw6qd.onion" nocase
    $s2 = "We are the RansomHub" nocase
    $s3 = "DO NOT MODIFY ENCRYPTED FILES YOURSELF." nocase
    $s4 = "Log in using the Client ID" nocase
    $s5 = "Your data is stolen and encrypted." nocase
    $s6 = "PDPL (Personal Data Protection Law)" nocase
    $s7 = "enter your Client ID" nocase

  condition:
    2 of them
}
