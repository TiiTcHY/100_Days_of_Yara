rule ransomnote_avoslocker
{
  meta:
    description = "Detects AvosLocker ransomware ransom note (avoslocker.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/avoslocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "AvosLocker"

  strings:
    $s1 = "avosjon4pfh3y7ew3jdwz6ofw7lljcxlbk7hcxxmnxlh5kvf2akcqjad" nocase
    $s2 = "avosqxh72b5ia23dl5fgwcpndkctuzqvh2iefk5imp3pi5gfhel5klad" nocase
    $s3 = "you must pay for the decryption key & application" nocase
    $s4 = "press release blog" nocase

  condition:
    2 of ($s*)
}
