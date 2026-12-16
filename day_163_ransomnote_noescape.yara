rule ransomnote_noescape
{
  meta:
    description = "Detects NoEscape ransomware ransom note (HOW_TO_RECOVER_FILES.txt (and variants))"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/noescape"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "NoEscape"

  strings:
    $s1 = "noescaperjh3gg6oy7rck57fiefyuzmj7kmvojxgvlmwd5pdzizrb7ad" nocase
    $s2 = "noescapemsqxvizdxyl7f7rmg5cdjwp33pg2wpmiaaibilb4btwzttad" nocase
    $s3 = "bwjbbpbcihglahwxxusmyy2nxqdc4oqy4rvyhayn4dxhqzji4qi7taid" nocase
    $s4 = "infected by NoEscape" nocase

  condition:
    1 of ($s*)
}
