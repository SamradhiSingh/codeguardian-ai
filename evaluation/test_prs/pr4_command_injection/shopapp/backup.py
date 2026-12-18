"""Nightly backup of uploaded files."""
import subprocess


def backup_folder(folder_name: str) -> int:
    """Archive a customer's upload folder. folder_name comes from the admin form."""
    cmd = f"tar -czf /backups/{folder_name}.tar.gz /srv/uploads/{folder_name}"
    return subprocess.call(cmd, shell=True)
