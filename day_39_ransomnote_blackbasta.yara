rule ransomnote_blackbasta
{
  meta:
    description = "Detects Black Basta ransomware ransom note (blackbasta1-4.txt, instructions_read_me.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blackbasta"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Black Basta"

  strings:
    $o1 = "aazsbsgya565vlu2c6bzy6yfiebkcbtvvcytvolt33s77xypi7nypxyd.onion" nocase
    $o2 = "bastad5huzwkepdixedg2gekg7jk22ato24zyllp6lnjx7wdtyctgvyd.onion" nocase
    $s1 = "Your company id for log in:" nocase
    $s3 = "encrypted by no_name_software" nocase
    $s4 = "Our name is BlackBasta Syndicate" nocase

  condition:
    any of them
}
