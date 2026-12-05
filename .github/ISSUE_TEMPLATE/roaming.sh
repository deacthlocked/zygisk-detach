fi
fi nmcli device status
systemctl is-active NetworkManager wpa_supplicant
if
nmcli device status
systemctl is-active NetworkManager wpa_supplicant
nmcli device wifi rescan
nmcli -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY device wifi list | grep -E "IN-USE|$CFE internet"
