rule ransomnote_satancd
{
  meta:
    description = "Detects SatanCD ransomware ransom note (Warning.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/satancd"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "SatanCD"

  strings:
    $s1 = "Your files has been encrypted By SatanCD" nocase
    $s2 = "fridayboycrazy@dark.net" nocase
    $s3 = "mzg4llxp4kaf4qq5s4hlentf45rjda3mzev3j6hlh2endarc2k6z6oyd.onion" nocase
    $s4 = "satancd-room" nocase

  condition:
    3 of ($s*)
}
