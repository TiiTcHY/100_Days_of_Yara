rule ransomnote_blackbyte
{
  meta:
    description = "Detects BlackByte ransomware ransom note (BB_Readme.txt, BB_Readme2.txt, BB_Readme_[rand].txt, blackbyte_v2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blackbyte"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlackByte"

  strings:
    $s1 = "Paste the URL in TOR Browser and you will be redirected to our chat" nocase
    $s2 = "Your Key to access the chat:" nocase
    $s3 = "Everyday of delaying will cause higer price" nocase
    $s4 = "DO NOT recommend using third-party tools to decrypt files" nocase
    $s5 = "I repeat, in this case, no one can help you!" nocase
    $s6 = "you must follow our steps" nocase
    $s7 = "chat access key won't be valid" nocase

  condition:
    4 of ($s*)
}
