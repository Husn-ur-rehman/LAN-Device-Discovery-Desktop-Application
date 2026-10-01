import logging
import sys

from lan_discovery.cli import main
#every module will need it
log = logging.getLogger("lan_discovery")



# this becomes __main__.py 
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
    except Exception as e:
        log.debug("Fatal error", exc_info=True)
        print(f"[!] An error occurred: {e}")
        sys.exit(1)
    finally:
        # The elevated copy runs in its own console, which closes on exit; keep it open to read the results.
        if any(arg.startswith("--elevated") for arg in sys.argv[1:]):
            try:
                input("\nPress Enter to close this window ...")
            except (EOFError, KeyboardInterrupt):
                pass
