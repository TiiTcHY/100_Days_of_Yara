rule ransomnote_everest
{
  meta:
    description = "Detects Everest ransomware ransom note (EVERESTRANSOMWARE.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/everest"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Everest"

  strings:
    $s1 = "Greetings from the Everest team" nocase
    $s2 = "everestaf@onionmail.org" nocase
    $s3 = "ransomocmou6mnbquqz44ewosbkjk3o5qjsl3orawojexfook2j7esad.onion" nocase
    $s4 = "Yours trully Everest Team" nocase
    $s5 = "Attack logbook (months of experience with your company)" nocase

  condition:
    2 of ($s*)
}
