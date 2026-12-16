rule ransomnote_hunters
{
  meta:
    description = "Detects Hunters ransomware ransom note (Contact Us.txt, Contact Us2.txt, READ ME NOW!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/hunters"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Hunters"

  strings:
    $s1 = "hunters33mmcwww7ek7q5ndahul6nmzmrsumfs6aenicbqon6mxfiqyd" nocase
    $s2 = "hunters55rdxciehoqzwv7vgyv6nt37tbwax2reroyzxhou7my5ejyid" nocase
    $s3 = "Inform your CEO about the incident ASAP" nocase
    $s4 = "HUNTERS INTERNATIONAL group" nocase

  condition:
    2 of them
}
