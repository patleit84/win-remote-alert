# WinRemoteAlert

Echtzeit-Benachrichtigungen für kritische Windows-Sicherheitsereignisse via [ntfy](https://ntfy.sh) oder Webhook – ohne dauerhaft laufenden Agenten oder Drittanbieter-Dienste.

## Überwachte Ereignisse

* **Security `4625`**: Fehlgeschlagene Anmeldungen (Benutzer, Quell-IP, SubStatus).
* **Security `4624`**: Erfolgreiche RDP-Logins (`LogonType 10`) sowie Netzwerk-Logins (`LogonType 3`) von externen IPs (lokales LAN wird herausgefiltert).
* **TerminalServices `21`**: Start einer Remotedesktop-Sitzung.
* **System `7045`**: Installation neuer Systemdienste (inkl. Filter für bekannte Windows-/Browser-Updater).
* **Sysmon `3`** *(optional, falls Sysmon installiert ist)*: Ausgehende Verbindungen typischer LOLBins (`powershell`, `cmd`, `mshta`, `rundll32`, `certutil`, `bitsadmin`, `wscript`, `cscript`) zu öffentlichen IPs.

## Funktionsweise

Das Setup legt unter `C:\ProgramData\WinRemoteAlert` das Auswerteskript sowie eine `config.json` ab, beschränkt die NTFS-ACLs auf `SYSTEM` und `Administratoren` und registriert Event-Trigger in der Aufgabenplanung (`\WinRemoteAlert\`). 

Jeder Trigger übergibt die exakte `EventRecordID` an PowerShell, sodass keine Ereignisse bei parallelen Logins verloren gehen. Identische Events werden für 60 Sekunden gedrosselt; alle Alarme landen zusätzlich in `alerts.log`.

## Installation

1. In der **ntfy**-App (iOS/Android/Web) ein neues Topic mit langem, zufälligem Namen abonnieren (auf öffentlichen ntfy-Instanzen dient der Topic-Name als Zugriffsschutz).
2. PowerShell **als Administrator** öffnen und ausführen:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
.\Install-WinRemoteAlert.ps1 -NtfyTopic "DEIN-GEHEIMES-TOPIC"