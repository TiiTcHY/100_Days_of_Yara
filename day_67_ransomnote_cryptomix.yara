rule ransomnote_cryptomix
{
  meta:
    description = "Detects CryptoMix ransomware ransom note (cryptomix.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cryptomix"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "CryptoMix"

  strings:
    $s1 = "ms.heisenberg@aol.com" nocase
    $s2 = "DECRYPT-ID-" nocase

  condition:
    any of ($s1, $s2)
}
