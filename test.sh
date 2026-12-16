sudo bash <<'EOF'

echo "=== BIOS VERSION ==="
dmidecode -s bios-version

echo "=== BOOT MODE ==="
if [ -d /sys/firmware/efi ]; then
    echo "UEFI: OK"
else
    echo "UEFI: NOT DETECTED"
fi

echo "=== UEFI BOOT ENTRIES ==="
efibootmgr -v

echo "=== SECURE BOOT ==="
mokutil --sb-state

echo "=== STORAGE ==="
lsblk -o NAME,SIZE,TYPE,FSTYPE,MODEL,TRAN,MOUNTPOINT

echo "=== PARTITION TABLES ==="
fdisk -l /dev/sda /dev/sdb

echo "=== EFI VARIABLES ==="
ls /sys/firmware/efi/efivars | grep -E '^Boot'

echo "=== HARDWARE ERRORS ==="
dmesg -T --level=err,crit,alert,emerg

echo "=== AUDIT COMPLETE ==="

EOF
