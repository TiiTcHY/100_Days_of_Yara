rule ransomnote_netrunner
{
  meta:
    description = "Detects NetRunner ransomware ransom note ([rand].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/netrunner"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "NetRunner"

  strings:
    $s1 = "You Have Been Breached By The NetRunner Team" nocase
    $s2 = "netrunnlekx5rsfc7l3k3wbczr5m7rbdlgmf6aeyvgo5rsakki6ljjqd" nocase
    $s3 = "netrunrsb3bivj5gnwajzxlig5qkteb6edgthxj7fmsvhkzxtwfxwaad" nocase
    $s4 = "Download And Install qTox Anonymous Chat From The Official Website" nocase
    $s5 = "Visit Our Blog And See File Samples" nocase

  condition:
    2 of ($s*)
}
