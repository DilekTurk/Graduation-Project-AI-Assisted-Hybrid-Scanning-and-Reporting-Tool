import subprocess


def run_nikto_scan(target_host: str, port: int):

    try:

        process = subprocess.Popen(
            ["wsl", "nikto", "-h", target_host, "-p", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW
        )

        return process

    except FileNotFoundError:

        return None



