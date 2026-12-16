rule ransomnote_arcus
{
  meta:
    description = "Detects Arcus ransomware ransom note (Arcus-ReadMe.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/arcus"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Arcus"

  strings:
    $s1 = "<<<< You Have Been Compromised >>>>" nocase
    $s2 = "arcusteam@firemail.cc" nocase
    $s3 = "arcuufpr5xxbbkin4mlidt7itmr6znlppk63jbtkeguuhszmc5g7qdyd" nocase
    $s4 = "6tdqqaxftvradka5d2frzgwixis7fmro7rfh4ettzcx7jfapkebe6jad" nocase
    $s5 = "Posted In our LeakBlog" nocase

  condition:
    2 of ($s*)
}
