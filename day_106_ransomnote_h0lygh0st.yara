rule ransomnote_h0lygh0st
{
  meta:
    description = "Detects H0lyGh0st ransomware ransom note (h0lygh0st.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/h0lygh0st"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "H0lyGh0st"

  strings:
    $s1 = "H0lyGh0stWebsite" nocase
    $s2 = "Please Read this text to decrypt all files encrypted" nocase
    $s3 = "We have uploaded all files to cloud" nocase
    $s4 = "Antivirus may block our unlocker, So disable antivirus first" nocase

  condition:
    2 of them
}
