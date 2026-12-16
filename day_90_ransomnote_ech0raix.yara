rule ransomnote_ech0raix
{
  meta:
    description = "Detects ech0raix ransomware ransom note (README_FOR_DECRYPT.txtt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ech0raix"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "ech0raix"

  strings:
    $s1 = "All your data has been locked(crypted)." nocase
    $s2 = "How to unlock(decrypt) instruction located in this TOR website" nocase
    $s3 = "veqlxhq7ub5qze3qy56zx2cig2e6tzsgxdspkubwbayqije6oatma6id.onion" nocase

  condition:
    any of them
}
