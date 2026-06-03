import { addMinutes, subMinutes } from "date-fns";
import type { Context } from "koa";
import { randomString } from "@shared/random";
import { getCookieDomain } from "@shared/utils/domains";
import env from "@server/env";
import Logger from "@server/logging/Logger";
import {
  AuthenticationError,
  InvalidRequestError,
  OAuthStateMismatchError,
} from "../errors";
import { safeEqual } from "./crypto";
import fetch from "./fetch";

/**
 * Generate a random nonce, persist it in a same-origin cookie, and return it
 * for embedding in the `state` parameter of an outbound OAuth flow that is
 * initiated server-side. The matching callback handler must read the same
 * cookie via {@link verifyOAuthStateNonce}.
 *
 * @param ctx The Koa context for the request initiating the OAuth flow.
 * @param cookieName The cookie used to persist the nonce, unique per provider.
 * @returns The generated nonce.
 */
export function generateOAuthStateNonce(
  ctx: Context,
  cookieName: string
): string {
  const nonce = randomString(32);
  ctx.cookies.set(cookieName, nonce, {
    httpOnly: true,
    sameSite: "lax",
    expires: addMinutes(new Date(), 10),
    domain: getCookieDomain(ctx.hostname, env.isCloudHosted),
  });
  return nonce;
}

/**
 * Read a one-time OAuth nonce cookie, clear it, and timing-safe-compare it
 * against the nonce carried in the OAuth `state`. Throws when missing or
 * mismatched, providing CSRF protection for OAuth callbacks that perform
 * account-linking actions.
 *
 * @param ctx The Koa context for the callback request.
 * @param cookieName The cookie used to persist the nonce, unique per provider.
 * @param stateNonce The nonce extracted from the parsed OAuth state.
 * @throws {OAuthStateMismatchError} When the cookie is missing or does not
 *   match the supplied nonce.
 */
export function verifyOAuthStateNonce(
  ctx: Context,
  cookieName: string,
  stateNonce: string | undefined
): void {
  const cookieNonce = ctx.cookies.get(cookieName);
  ctx.cookies.set(cookieName, "", {
    httpOnly: true,
    sameSite: "lax",
    expires: subMinutes(new Date(), 1),
    domain: getCookieDomain(ctx.hostname, env.isCloudHosted),
  });

  if (!safeEqual(cookieNonce, stateNonce)) {
    throw OAuthStateMismatchError();
  }
}

export default abstract class OAuthClient {
  private clientId: string;
  private clientSecret: string;
  protected authMethod?: "client_secret_basic" | "client_secret_post";

  protected endpoints = {
    authorize: "",
    token: "",
    userinfo: "",
  };

  constructor(clientId: string, clientSecret: string) {
    this.clientId = clientId;
    this.clientSecret = clientSecret;
  }

  userInfo = async (accessToken: string) => {
    let data;
    let response;

    try {
      response = await fetch(this.endpoints.userinfo, {
        method: "GET",
        allowPrivateIPAddress: true,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json",
        },
      });
    } catch (err) {
      throw InvalidRequestError(err.message);
    }

    const success = response.status >= 200 && response.status < 300;
    if (!success) {
      throw AuthenticationError();
    }

    try {
      data = await response.json();
    } catch (err) {
      throw InvalidRequestError(err.message);
    }

    return data;
  };

  async rotateToken(
    _accessToken: string,
    refreshToken: string,
    endpoint = this.endpoints.token
  ): Promise<{
    accessToken: string;
    refreshToken?: string;
    expiresAt?: Date;
  }> {
    let data;
    let response;

    try {
      Logger.debug("utils", "Rotating token", { endpoint });

      const body = new URLSearchParams({
        refresh_token: refreshToken,
        grant_type: "refresh_token",
      });

      // Determine authentication method
      const useBasicAuth = this.authMethod === "client_secret_basic";

      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
      };

      if (useBasicAuth) {
        // Use HTTP Basic Auth
        const credentials = Buffer.from(
          `${this.clientId}:${this.clientSecret}`
        ).toString("base64");
        headers["Authorization"] = `Basic ${credentials}`;
      } else {
        // Use client_secret_post (default)
        body.append("client_id", this.clientId);
        body.append("client_secret", this.clientSecret);
      }

      response = await fetch(endpoint, {
        method: "POST",
        allowPrivateIPAddress: true,
        headers,
        body: body,
      });
      data = await response.json();
    } catch (err) {
      throw InvalidRequestError(err.message);
    }

    const success = response.status >= 200 && response.status < 300;
    if (!success) {
      throw AuthenticationError();
    }

    return {
      refreshToken: data.refresh_token,
      accessToken: data.access_token,
      expiresAt: data.expires_in
        ? new Date(Date.now() + data.expires_in * 1000)
        : undefined,
    };
  }
}
