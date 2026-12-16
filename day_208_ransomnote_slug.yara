rule ransomnote_slug
{
  meta:
    description = "Detects Slug ransomware ransom note (excel error.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/slug"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Slug"

  strings:
    $s1 = "We stole a 1T file from this location" nocase
    $s2 = "Our poison ID" nocase
    $s3 = "All your files were stolen by us" nocase
    $s4 = "3ytm3d25hfzvbylkxiwyqmpvzys5of7l4pbosm7ol7czlkplgukjq6yd.onion" nocase

  condition:
    2 of ($s*)
}
