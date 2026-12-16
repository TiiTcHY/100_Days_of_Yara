rule ransomnote_risen
{
  meta:
    description = "Detects Risen ransomware ransom note (Risen_Note.txt, Risen_Guide2.hta)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/risen"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Risen"

  strings:
    $s1 = "RisenNote :" nocase
    $s4 = "s2wk77h653qn54csf4gp52orhem4y72dgxsquxulf255pcymazeepbyd.onion" nocase
    $s5 = "o6pi3u67zyag73ligtsupin5rjkxpfrbofwoxnhimpgpfttxqu7lsuyd.onion" nocase
    $s5b = "Happycat@cyberfear.com" nocase
    $s6 = "bluecrap@my.com" nocase
    $s2 = "TELEGRAM:@tokyosupp" nocase
    $s7 = "Leave subject as your machine id" nocase
    $s8 = "your cryptor as soon as possible" nocase
    $s9 = "<title>Risen</title>" nocase

  condition:
    any of them
}
