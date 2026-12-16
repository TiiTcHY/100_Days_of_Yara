rule ransomnote_knight
{
  meta:
    description = "Detects Knight ransomware ransom note (How To Restore Your Files.txt, How_To_Restore_Your_Files.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/knight"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Knight"

  strings:
    $s1 = "knight3xppu263m7g4ag3xlit2qxpryjwueobh7vjdc3zrscqlfu3pqd" nocase
    $s2 = "wy35mxvqxff4vufq64v4rrahxltn6ry33hjoogydwti6wbqutjaxrvid" nocase
    $s3 = "3r7zqtidvujbmfhx52sb34u4vwkh66baefmqzlbqpcnwm3krzipy37yd" nocase

  condition:
    1 of ($s1,$s2,$s3)
}
