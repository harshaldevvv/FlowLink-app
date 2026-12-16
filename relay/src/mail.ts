// Transactional account email sender via Cloudflare Email Service (`send_email` binding `EMAIL`).
// `env.EMAIL.send({to, from, subject, text, html})` matches the `SendEmail.send(EmailMessageBuilder)` overload in
// @cloudflare/workers-types (no raw MIME / `EmailMessage` needed). Never logs codes, tokens, passwords or addresses.
import type { MailEnv } from "./env";

export type { MailEnv } from "./env";

export type MailTemplate =
  | "verify"
  | "reset"
  | "password_changed"
  | "google_linked"
  | "account_deleted"
  | "signup_attempt";

export type MailData = {
  code?: string;
};

type Rendered = { subject: string; text: string; html: string };

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const P = 'style="margin:0 0 14px"';

/** Plain HTML: no links, no images, no tracking. The code (if any) is big on its own line. */
function html(title: string, before: string[], code: string | undefined, after: string[]): string {
  const paras = (a: string[]) => a.map((p) => `<p ${P}>${esc(p)}</p>`).join("");
  const big = code
    ? `<p style="margin:18px 0;font-size:32px;font-weight:700;letter-spacing:6px;font-family:Consolas,Menlo,monospace">${esc(code)}</p>`
    : "";
  return (
    `<!doctype html><html><body style="margin:0;padding:24px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.5;color:#111">` +
    `<h2 style="margin:0 0 16px;font-size:18px">${esc(title)}</h2>${paras(before)}${big}${paras(after)}` +
    `<p style="margin:18px 0 0;color:#666;font-size:13px">FlowLink</p></body></html>`
  );
}

function codeMail(subject: string, intro: string, code: string, ignore: string): Rendered {
  const after = ["This code is valid for 10 minutes. Never share it with anyone.", ignore];
  return {
    subject,
    text: `${intro}\n\n    ${code}\n\n${after.join("\n")}\n\nFlowLink`,
    html: html(subject, [intro], code, after),
  };
}

function noteMail(subject: string, paras: string[]): Rendered {
  return { subject, text: `${paras.join("\n\n")}\n\nFlowLink`, html: html(subject, paras, undefined, []) };
}

function renderMail(template: MailTemplate, data: MailData): Rendered {
  const code = data.code ?? "";
  switch (template) {
    case "verify":
      return codeMail(
        "Your FlowLink verification code",
        "Use this code to verify your email for FlowLink:",
        code,
        "If you did not create a FlowLink account, ignore this email.",
      );
    case "reset":
      return codeMail(
        "Your FlowLink password reset code",
        "Use this code to reset your FlowLink password:",
        code,
        "If you did not request a reset, ignore this email and your password stays as it is.",
      );
    case "password_changed":
      return noteMail("Your FlowLink password was changed", [
        "The password of your FlowLink account was just changed.",
        "If this was not you, reset your password in FlowLink right away.",
      ]);
    case "google_linked":
      return noteMail("Google sign-in linked to your FlowLink account", [
        "Google sign-in was just linked to your FlowLink account.",
        "If this was not you, reset your password and review your signed-in devices in FlowLink.",
      ]);
    case "account_deleted":
      return noteMail("Your FlowLink account was deleted", [
        "Your FlowLink account, its sessions and its license links were deleted.",
        "If this was not you, contact support.",
      ]);
    case "signup_attempt":
      return noteMail("Someone tried to sign up with your email", [
        "Someone tried to create a FlowLink account with this email address. An account already exists, so nothing was changed.",
        "If this was you, sign in or use Forgot password in FlowLink. If not, you can ignore this email.",
      ]);
  }
}

export async function sendMail(
  env: MailEnv,
  email: string,
  template: MailTemplate,
  data: MailData = {},
): Promise<boolean> {
  if (!env.EMAIL) return false;
  const from = env.MAIL_FROM ?? "FlowLink <login@harshal.dev>";
  const { subject, text, html } = renderMail(template, data);
  try {
    await env.EMAIL.send({ to: email, from, subject, text, html });
    return true;
  } catch (e) {
    console.error("mail_send_failed", e instanceof Error ? e.name : "error");
    return false;
  }
}
