"""Start an optional Microsoft WinML SDK server for WinTrace on loopback."""

import argparse
from importlib.metadata import version
from pathlib import Path
from threading import Event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="phi-4-mini", help="Foundry catalog alias or model ID")
    parser.add_argument("--port", type=int, choices=range(1024, 65536), metavar="PORT", default=39839)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--download", action="store_true", help="Allow the SDK to download missing model files")
    args = parser.parse_args()
    try:
        from foundry_local_sdk import Configuration, FoundryLocalManager
    except ImportError as exc:
        parser.exit(1, f"Microsoft Foundry Local SDK is unavailable: {exc}\n")
    args.data_dir.mkdir(parents=True, exist_ok=True)
    endpoint = f"http://127.0.0.1:{args.port}"
    FoundryLocalManager.initialize(Configuration(
        app_name="wintrace-foundry", app_data_dir=str(args.data_dir.resolve()),
        web=Configuration.WebService(urls=endpoint),
    ))
    manager = FoundryLocalManager.instance
    catalog = manager.catalog
    if args.download:
        model = catalog.get_model(args.model)
        if model is None:
            parser.exit(1, "The selected model was not found in the Foundry Local catalog.\n")
        print(f"Downloading {model.id} if needed.", flush=True)
        model.download(lambda percent: print(f"\rDownload {percent:5.1f}%", end="", flush=True))
        print(flush=True)
    else:
        model = next((item for item in catalog.get_cached_models()
                      if args.model in {item.id, item.alias}), None)
        if model is None:
            parser.exit(1, "Model is absent from the local cache. Run with --download to authorize retrieval.\n")
    model.load()
    try:
        manager.start_web_service()
        try:
            print(f"Endpoint: {endpoint}\nModel ID: {model.id}\n"
                  f"Core version: {version('foundry-local-core-winml')}", flush=True)
            Event().wait()
        except KeyboardInterrupt:
            pass
        finally:
            manager.stop_web_service()
    finally:
        model.unload()


if __name__ == "__main__":
    main()
