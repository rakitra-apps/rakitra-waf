// SPDX-License-Identifier: AGPL-3.0-only
import Activity from "@lucide/svelte/icons/activity";
import AppWindow from "@lucide/svelte/icons/app-window";
import Globe from "@lucide/svelte/icons/globe";
import House from "@lucide/svelte/icons/house";
import Radio from "@lucide/svelte/icons/radio";
import Server from "@lucide/svelte/icons/server";
import Settings from "@lucide/svelte/icons/settings";
import Shield from "@lucide/svelte/icons/shield";
import Sparkles from "@lucide/svelte/icons/sparkles";
import type { Component } from "svelte";
import { t } from './i18n';

export type Page = {
  path: string;
  label: string;
  /** Needed to see it. */
  scope?: string;
  /** Loaded when it is opened (UI-05). Absent when it does not exist yet. */
  load?: () => Promise<{ default: Component }>;
  /** Fills the window and scrolls by itself. */
  full?: boolean;
};

type Section = {
  /** Where the menu leads. */
  path: string;
  label: string;
  icon: typeof House;
  pages: Page[];
  /** Shows one item of the list, below this path. */
  detail?: Page;
  /** Only in the menu while this has been turned on. */
  optional?: "live_traffic";
};

export const navigation: Section[] = [
  {
    path: "/",
    label: t('Home'),
    icon: House,
    pages: [
      {
        path: "/",
        label: t('Home'),
        load: () => import("../pages/home.svelte"),
      },
    ],
  },
  {
    path: "/traffic",
    label: t('Live traffic'),
    icon: Radio,
    optional: "live_traffic",
    pages: [
      {
        path: "/traffic",
        label: t('Live traffic'),
        scope: "events:read",
        load: () => import("../pages/traffic.svelte"),
      },
    ],
  },
  {
    path: "/chat",
    label: t('AI chat'),
    icon: Sparkles,
    pages: [
      {
        path: "/chat",
        label: t('AI chat'),
        scope: "advisor:chat",
        load: () => import("../pages/chat.svelte"),
        full: true,
      },
    ],
  },
  {
    path: "/apps",
    label: t('Applications'),
    icon: AppWindow,
    pages: [
      {
        path: "/apps",
        label: t('Applications'),
        scope: "apps:read",
        load: () => import("../pages/apps.svelte"),
      },
    ],
    detail: {
      path: "/apps/",
      label: t('Applications'),
      scope: "apps:read",
      load: () => import("../pages/app-detail.svelte"),
    },
  },
  {
    path: "/activity",
    label: t('Activity'),
    icon: Activity,
    pages: [
      {
        path: "/activity",
        label: t('Events'),
        scope: "events:read",
        load: () => import("../pages/event.svelte"),
      },
      {
        path: "/activity/incidents",
        label: t('Incidents'),
        scope: "events:read",
        load: () => import("../pages/incidents.svelte"),
      },
      {
        path: "/activity/false-positive",
        label: t('Blocked by mistake?'),
        scope: "events:read",
        load: () => import("../pages/false-positive.svelte"),
      },
      {
        path: "/activity/exceptions",
        label: t('Exceptions'),
        scope: "exceptions:read",
        load: () => import("../pages/exceptions.svelte"),
      },
      {
        path: "/activity/statistics",
        label: t('Statistics'),
        scope: "events:read",
        load: () => import("../pages/statistics.svelte"),
      },
    ],
    detail: {
      path: "/activity/incidents/",
      label: t('Incidents'),
      scope: "events:read",
      load: () => import("../pages/incident-detail.svelte"),
    },
  },
  {
    path: "/protection",
    label: t('Protection'),
    icon: Shield,
    pages: [
      {
        path: "/protection",
        label: t('Rules'),
        scope: "rules:read",
        load: () => import("../pages/rules.svelte"),
      },
      {
        path: "/protection/access",
        label: t('IPs and countries'),
        scope: "access:read",
        load: () => import("../pages/access.svelte"),
      },
      {
        path: "/protection/api",
        label: t('API protection'),
        scope: "config:read",
        load: () => import("../pages/api-schema.svelte"),
      },
      {
        path: "/protection/readiness",
        label: t('Ready to block?'),
        scope: "apps:read",
        load: () => import("../pages/readiness.svelte"),
      },
      {
        path: "/protection/replay",
        label: t('Try a change'),
        scope: "replay",
        load: () => import("../pages/replay.svelte"),
      },
      {
        path: "/protection/packages",
        label: t('Rule packages'),
        scope: "config:read",
        load: () => import("../pages/packages.svelte"),
      },
    ],
    detail: {
      path: "/protection/rules/",
      label: t('Rules'),
      scope: "config:read",
      load: () => import("../pages/rule-detail.svelte"),
    },
  },
  {
    path: "/server",
    label: t('Server'),
    icon: Server,
    pages: [
      {
        path: "/server",
        label: t('Security check'),
        scope: "doctor:read",
        load: () => import("../pages/doctor.svelte"),
      },
      {
        path: "/server/cluster",
        label: t('Servers'),
        scope: "config:read",
        load: () => import("../pages/cluster.svelte"),
      },
      {
        path: "/server/metrics",
        label: t('Monitoring'),
        scope: "config:write",
        load: () => import("../pages/metrics.svelte"),
      },
      {
        path: "/server/backup",
        label: t('Backup'),
        scope: "backup:write",
        load: () => import("../pages/backup.svelte"),
      },
      {
        path: "/server/updates",
        label: t('Updates'),
        scope: "update:write",
        load: () => import("../pages/updates.svelte"),
      },
      {
        path: "/server/remote",
        label: t('Remote access'),
        scope: "config:write",
        load: () => import("../pages/remote.svelte"),
      },
    ],
  },
  {
    path: "/dns",
    label: t('DNS Provider'),
    icon: Globe,
    pages: [
      {
        path: "/dns",
        label: t('Records'),
        scope: "dns:read",
        load: () => import("../pages/dns.svelte"),
      },
      {
        path: "/dns/provider",
        label: t('Provider'),
        scope: "config:write",
        load: () => import("../pages/dns-provider.svelte"),
      },
      {
        path: "/dns/addresses",
        label: t('Addresses'),
        scope: "config:write",
        load: () => import("../pages/dns-addresses.svelte"),
      },
    ],
  },
  {
    path: "/settings",
    label: t('Settings'),
    icon: Settings,
    pages: [
      {
        path: "/settings",
        label: t('My account'),
        load: () => import("../pages/account.svelte"),
      },
      {
        path: "/settings/language",
        label: t('Language and time'),
        load: () => import("../pages/language.svelte"),
      },
      {
        path: "/settings/users",
        label: t('Users'),
        scope: "accounts:write",
        load: () => import("../pages/users.svelte"),
      },
      {
        path: "/settings/token",
        label: t('API tokens'),
        scope: "accounts:write",
        load: () => import("../pages/token.svelte"),
      },
      {
        path: "/settings/notifications",
        label: t('Notifications'),
        scope: "config:write",
        load: () => import("../pages/notifications.svelte"),
      },
      {
        path: "/settings/advisor",
        label: t('AI Advisor'),
        scope: "config:write",
        load: () => import("../pages/advisor.svelte"),
      },
      {
        path: "/settings/data",
        label: t('Data and privacy'),
        scope: "config:write",
        load: () => import("../pages/data.svelte"),
      },
      {
        path: "/settings/configuration",
        label: t('Configuration'),
        scope: "config:read",
        load: () => import("../pages/configuration.svelte"),
      },
      {
        path: "/settings/audit",
        label: t('Audit log'),
        scope: "audit:read",
        load: () => import("../pages/audit.svelte"),
      },
    ],
  },
];

export const findPage = (path: string) => {
  for (const section of navigation) {
    const page =
      section.pages.find((page) => page.path === path) ??
      (section.detail && path.startsWith(section.detail.path)
        ? section.detail
        : undefined);
    if (page) return { section, page };
  }
  return {};
};
