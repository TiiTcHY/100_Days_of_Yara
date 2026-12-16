rule ransomnote_maze
{
  meta:
    description = "Detects Maze ransomware ransom note (DECRYPT-FILES.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/maze"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Maze"

  strings:
    $s1 = "---BEGIN MAZE KEY---" nocase
    $s2 = "mazedecrypt.top" nocase
    $s3 = "THIS IS A SPECIAL BLOCK WITH A PERSONAL AND CONFIDENTIAL INFORMATION" nocase
    $s4 = "aoacugmutagkwctu.onion" nocase

  condition:
    any of ($s1, $s2) or ($s3 and $s4)
}
