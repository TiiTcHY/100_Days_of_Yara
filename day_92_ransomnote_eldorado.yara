rule ransomnote_eldorado
{
  meta:
    description = "Detects El_Dorado ransomware ransom note (HOW_RETURN_YOUR_DATA.TXT, HOW_RETURN_YOUR_DATA_2.TXT); onion and note template shared with BlackLock"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/eldorado"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "El_Dorado"

  strings:
    $s1 = "panela3eefdzfzxzxcshfnbustdprtlhlbe3x2fqomdz7t33iqtzvjyd.onion" nocase
    $s2 = "panelqbinglxczi2gqkwderfvgq6bcv5cbjwxrksjtvr5xv7ozh5wqad.onion" nocase

  condition:
    any of them
}
