"""Manual paid provider smoke test. Import and collection have no side effects."""


def main():
    import argparse
    import os
    from dotenv import load_dotenv
    from google import genai
    from google.genai import types

    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", required=True)
    parser.parse_args()
    load_dotenv()
    if os.getenv("USE_GEMINI", "").lower() != "true" or not os.getenv("GEMINI_API_KEY"):
        parser.error("Explicit Gemini configuration required")
    options = types.HttpOptions(timeout=30000, retry_options=types.HttpRetryOptions(attempts=1))
    with genai.Client(api_key=os.environ["GEMINI_API_KEY"], http_options=options) as client:
        response = client.models.generate_content(
            model=os.getenv("GEMINI_INVESTIGATION_MODEL", "gemini-2.5-flash"),
            contents="Explain brute force attacks in 2 lines.",
        )
        print(response.text)


if __name__ == "__main__":
    main()
