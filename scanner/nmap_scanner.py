import subprocess


def run_nmap_scan(target: str):

    try:

        process = subprocess.Popen(
            ["nmap", target],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW  #Eklendi
        )

        return process

    except FileNotFoundError:

        return None
