import { useState } from "react";
import { publicApi } from "../api";


export default function Login({
  onAuthenticated,
  sessionNotice = "",
}) {
  const [mode, setMode] = useState("login");

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const registering = mode === "register";


  function changeMode() {
    setMode(registering ? "login" : "register");
    setPassword("");
    setError("");
    setMessage("");
  }


  async function handleSubmit(event) {
    event.preventDefault();

    if (busy) return;

    setError("");
    setMessage("");

    const normalizedUsername = username.trim();

    if (!normalizedUsername || !password) {
      setError("Username and password are required.");
      return;
    }

    if (registering) {
      const passwordBytes =
        new TextEncoder().encode(password).length;

      if (passwordBytes < 1 || passwordBytes > 72) {
        setError("Password must contain 1–72 UTF-8 bytes.");
        return;
      }
    }

    setBusy(true);

    try {
      if (registering) {
        await publicApi.post("/auth/register", {
          username: normalizedUsername,
          email: email.trim(),
          password,
        });

        setMode("login");

        setMessage(
          "Account created. Sign in to continue."
        );

        setPassword("");

      } else {
        const response = await publicApi.post(
          "/auth/login",
          {
            username: normalizedUsername,
            password,
          }
        );

        const token = response.data?.access_token;

        if (
          typeof token !== "string" ||
          !token ||
          response.data?.token_type?.toLowerCase() !==
            "bearer"
        ) {
          throw new Error(
            "Invalid authentication response"
          );
        }

        setPassword("");

        onAuthenticated({
          username: normalizedUsername,
          token,
        });
      }

    } catch (err) {
      const status = err.response?.status;

      if (status === 401) {
        setError("Invalid username or password.");

      } else if (status === 400 && registering) {
        setError(
          "Registration failed. The account may already exist."
        );

      } else if (status === 422) {
        setError("Please check the entered information.");

      } else {
        setError(
          "Unable to authenticate. Check the backend connection."
        );
      }

    } finally {
      setBusy(false);
    }
  }


  const inputClass =
    "w-full px-4 py-3 rounded border " +
    "border-cyber-green/20 bg-black/40 " +
    "text-slate-100 outline-none " +
    "focus:border-cyber-green transition-colors";


  return (
    <div className="min-h-screen flex items-center justify-center bg-cyber-bg bg-grid-pattern font-mono p-6">

      <div className="w-full max-w-md border border-cyber-green/30 rounded-lg bg-black/70 p-8 shadow-2xl">

        <div className="mb-8">
          <div className="flex items-center gap-3 mb-3">
            <span className="w-3 h-3 rounded-full bg-cyber-green" />

            <h1 className="text-2xl font-bold tracking-widest text-cyber-green">
              THREATCOPILOT
            </h1>
          </div>

          <p className="text-sm text-slate-400">
            Security Operations Workspace
          </p>
        </div>

        <h2 className="text-lg text-slate-100 mb-5">
          {registering ? "Create account" : "Analyst sign in"}
        </h2>

        {sessionNotice && (
          <div
            role="status"
            className="mb-4 p-3 border border-amber-700 rounded text-amber-300 text-sm"
          >
            {sessionNotice}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mb-4 p-3 border border-red-800 rounded text-red-300 text-sm"
          >
            {error}
          </div>
        )}

        {message && (
          <div
            role="status"
            className="mb-4 p-3 border border-cyber-green/30 rounded text-cyber-green text-sm"
          >
            {message}
          </div>
        )}

        <form
          onSubmit={handleSubmit}
          className="space-y-5"
        >

          <div>
            <label
              htmlFor="username"
              className="block text-xs text-slate-400 mb-2"
            >
              USERNAME
            </label>

            <input
              id="username"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className={inputClass}
              required
              disabled={busy}
            />
          </div>

          {registering && (
            <div>
              <label
                htmlFor="email"
                className="block text-xs text-slate-400 mb-2"
              >
                EMAIL
              </label>

              <input
                id="email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className={inputClass}
                required
                disabled={busy}
              />
            </div>
          )}

          <div>
            <label
              htmlFor="password"
              className="block text-xs text-slate-400 mb-2"
            >
              PASSWORD
            </label>

            <input
              id="password"
              type="password"
              autoComplete={
                registering
                  ? "new-password"
                  : "current-password"
              }
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputClass}
              required
              disabled={busy}
            />
          </div>

          <button
            type="submit"
            disabled={busy}
            className="w-full py-3 mt-2 rounded border border-cyber-green/60 bg-cyber-green/10 text-cyber-green font-semibold hover:bg-cyber-green/20 disabled:opacity-50 transition-all"
          >
            {busy
              ? "PROCESSING..."
              : registering
                ? "CREATE ACCOUNT"
                : "SIGN IN"}
          </button>

        </form>

        <button
          type="button"
          onClick={changeMode}
          disabled={busy}
          className="mt-6 text-sm text-slate-400 hover:text-cyber-green transition-colors"
        >
          {registering
            ? "Already registered? Sign in"
            : "New analyst? Create an account"}
        </button>

      </div>
    </div>
  );
}