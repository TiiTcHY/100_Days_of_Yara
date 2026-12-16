rule ransomnote_morpheus
{
  meta:
    description = "Detects Morpheus ransomware ransom note (_README_.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/morpheus"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Morpheus"

  strings:
    $s4 = "morpheus@onionmail.com" nocase
    $s5 = "izsp6ipui4ctgxfugbgtu65kzefrucltyfpbxplmfybl5swiadpljmyd" nocase

  condition:
    $s4 or $s5
}
