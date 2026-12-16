rule ransomnote_crypto24
{
  meta:
    description = "Detects Crypto24 ransomware ransom note (Decryption.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/crypto24"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Crypto24"

  strings:
    $s1 = "*** We are Crypto24 Group ***" nocase
    $s2 = "j5o5y2feotmhvr7cbcp2j2ewayv5mn5zenl3joqwx67gtfchhezjznad" nocase
    $s3 = "05e034eb421832ae9209e9c17441c93ee4509f2e6dae2b23595763e0a19fdcee52" nocase

  condition:
    any of them
}
