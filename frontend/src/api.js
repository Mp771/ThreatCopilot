import axios from "axios";

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  "http://127.0.0.1:8000"
).replace(/\/+$/, "");

let accessToken = null;
let unauthorizedHandler = null;


export function setAccessToken(token) {
  accessToken = token;
}


export function clearAccessToken() {
  accessToken = null;
}


export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;

  return () => {
    if (unauthorizedHandler === handler) {
      unauthorizedHandler = null;
    }
  };
}


export const publicApi = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
});


const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 60000,
});


api.interceptors.request.use((config) => {
  const backendOrigin = new URL(API_BASE_URL).origin;

  const target = new URL(
    config.url || "",
    config.baseURL || `${API_BASE_URL}/`
  );

  // Never attach authentication to another origin.
  if (target.origin !== backendOrigin) {
    throw new Error("Unapproved API destination");
  }

  if (accessToken) {
    config.headers.Authorization = `Bearer ${accessToken}`;
  }

  return config;
});


api.interceptors.response.use(
  (response) => response,

  (error) => {
    const requestAuthorization =
      error.config?.headers?.get?.("Authorization") ||
      error.config?.headers?.Authorization;

    if (
      error.response?.status === 401 &&
      accessToken &&
      requestAuthorization === `Bearer ${accessToken}`
    ) {
      clearAccessToken();

      unauthorizedHandler?.();
    }

    return Promise.reject(error);
  }
);


export default api;