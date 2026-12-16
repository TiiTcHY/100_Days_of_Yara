rule ransomnote_magniber
{
  meta:
    description = "Detects Magniber ransomware ransom note (magniber.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/magniber"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Magniber"

  strings:
    $s1 = "ALL YOUR DOCUMENTS PHOTOS DATABASES AND OTHER IMPORTANT FILES HAVE BEEN ENCRYPTED!" nocase
    $s2 = "Your files are NOT damaged! Your files are modified only. This modification is reversible." nocase
    $s3 = "The only 1 way to decrypt your files is to receive the private key and decryption program." nocase
    $s4 = "Also you can use temporary addresses on your personal page without using" nocase

  condition:
    2 of ($s*)
}
