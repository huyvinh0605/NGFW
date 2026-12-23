"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";
import { useState } from "react";
import {
  LayoutDashboard,
  Activity,
  Shield,
  Network,
  Monitor,
  FileText,
  Bug,
  Gauge,
  Settings,
  Bell,
  Wifi,
  Tag,
  Eye,
  ShieldCheck,
  Router,
  Cable,
  ShieldX,
  TrendingUp,
  AlertTriangle,
  CheckCircle,
  XCircle,
  ChevronDown,
  ChevronRight,
  Route,
  Layers,
  Factory
} from "lucide-react";

const menuItems = [
  {
    title: "Configuration JSON",
    href: "/configuration",
    icon: FileText,
    badge: null,
    submenu: null
  },
  {
    title: "Dashboard",
    href: "/",
    icon: LayoutDashboard,
    badge: null,
    submenu: null
  },
  {
    title: "Traffic Monitor",
    href: "/traffic-monitor",
    icon: Activity,
    badge: null,
    submenu: null
  },
  {
    title: "Firewall Rules",
    href: "/firewall-rules",
    icon: Shield,
    badge: null,
    submenu: null
  },
  {
    title: "Network",
    href: "/network",
    icon: Network,
    badge: null,
    submenu: [
      {
        title: "Interface",
        href: "/network/interfaces",
        icon: Wifi,
        description: "Physical and virtual network interfaces"
      },
      {
        title: "Static Route",
        href: "/network/static-routes",
        icon: Route,
        description: "Configure static routing tables"
      },
      {
        title: "VLAN",
        href: null,
        icon: Tag,
        description: "Planned"
      }
    ]
  },
  {
    title: "IPS",
    href: "/ips",
    icon: ShieldCheck,
    badge: null,
    submenu: [
      {
        title: "Signatures",
        href: "/ips/signatures",
        icon: ShieldCheck,
        description: "Manage IPS signatures and rules"
      },
      {
        title: "Threat Prevention",
        href: "/ips/threat-prevention",
        icon: ShieldX,
        description: "Configure threat prevention policies"
      },
      {
        title: "Vulnerability Protection",
        href: "/ips/vulnerability-protection",
        icon: Bug,
        description: "Vulnerability scanning and protection"
      },
      {
        title: "Malware Protection",
        href: "/ips/malware-protection",
        icon: Bug,
        description: "Malware detection and prevention"
      },
      {
        title: "Botnet Protection",
        href: "/ips/botnet-protection",
        icon: Shield,
        description: "Botnet detection and blocking"
      },
      {
        title: "IPS Logs",
        href: "/ips/logs",
        icon: FileText,
        description: "View IPS detection logs and alerts"
      },
      {
        title: "IPS Settings",
        href: "/ips/settings",
        icon: Settings,
        description: "Configure IPS engine settings"
      }
    ]
  },
  {
    title: "Logs",
    href: "/logs",
    icon: FileText,
    badge: null,
    submenu: null
  },
  {
    title: "Admission",
    href: null,
    icon: Gauge,
    badge: null,
    submenu: null
  },
  {
    title: "Alert",
    href: "/alerts",
    icon: Bell,
    badge: null,
    submenu: null
  },
];

export default function Sidebar() {
  const pathname = usePathname();
  const [openMenus, setOpenMenus] = useState<{ [key: string]: boolean }>({});

  const toggleMenu = (title: string) => {
    setOpenMenus(prev => ({
      ...prev,
      [title]: !prev[title]
    }));
  };

  const isMenuActive = (item: any) => {
    if (item.href === "/" && pathname === "/") return true;
    if (item.href !== "/" && pathname.startsWith(item.href)) return true;
    if (item.submenu) {
      return item.submenu.some((sub: any) => pathname === sub.href);
    }
    return false;
  };

  return (
    <div className="fw-sidebar" data-page={pathname}>
      {/* Navigation */}
      <nav className="flex-1 min-h-0 px-2 py-3 space-y-1 overflow-y-auto">
        {menuItems.map((item) => {
          if (!item.href) return (
            <div key={item.title} aria-disabled="true" className="flex items-center px-3 py-2 text-ui-control font-medium text-fw-muted">
              <item.icon className="w-4 h-4 mr-2 shrink-0" />
              <span>{item.title}</span>
            </div>
          );
          const isActive = isMenuActive(item);
          const hasSubmenu = item.submenu && item.submenu.length > 0;
          const isSubmenuOpen = openMenus[item.title];

          return (
            <div key={item.href}>
              {hasSubmenu ? (
                <div>
                  <button
                    onClick={() => toggleMenu(item.title)}
                    className={cn(
                      "flex items-center w-full px-3 py-2 text-ui-control font-medium rounded-sm transition-colors",
                      isActive
                        ? "bg-fw-hover text-fw-heading border-l-2 border-l-fw-accent"
                        : "text-fw-text border-l-2 border-l-transparent hover:bg-fw-hover hover:text-fw-heading"
                    )}
                  >
                    <item.icon className={cn(
                      "w-4 h-4 mr-2 shrink-0",
                      isActive ? "text-fw-accent" : "text-fw-muted"
                    )} />
                    <span className="flex-1 text-left">{item.title}</span>
                    {isSubmenuOpen ? (
                      <ChevronDown className="w-4 h-4" />
                    ) : (
                      <ChevronRight className="w-4 h-4" />
                    )}
                    {item.badge && (
                      <span className="inline-flex items-center px-2 py-1 text-ui-meta font-medium bg-fw-danger/10 text-fw-danger rounded-full">
                        {item.badge}
                      </span>
                    )}
                  </button>
                  {isSubmenuOpen && (
                    <div className="ml-3 mt-1 space-y-1">
                      {item.submenu.map((sub: any) => {
                        if (!sub.href) return (
                          <div key={sub.title} aria-disabled="true" className="flex items-center px-3 py-2 text-ui-control text-fw-muted">
                            <sub.icon className="w-3.5 h-3.5 mr-2 shrink-0" />
                            <div><div className="font-medium">{sub.title}</div><div className="text-ui-meta">{sub.description}</div></div>
                          </div>
                        );
                        const isSubActive = pathname === sub.href;
                        return (
                          <Link
                            key={sub.href}
                            href={sub.href}
                            className={cn(
                              "flex items-center px-3 py-2 text-ui-control rounded-sm transition-colors",
                              isSubActive
                                ? "bg-fw-hover text-fw-heading border-l-2 border-l-fw-accent"
                                : "text-fw-text border-l-2 border-l-transparent hover:bg-fw-hover hover:text-fw-heading"
                            )}
                          >
                            <sub.icon className={cn(
                              "w-3.5 h-3.5 mr-2 shrink-0",
                              isSubActive ? "text-fw-accent" : "text-fw-muted"
                            )} />
                            <div className="flex-1">
                              <div className="font-medium">{sub.title}</div>
                              <div className="text-ui-meta text-fw-muted">{sub.description}</div>
                            </div>
                          </Link>
                        );
                      })}
                    </div>
                  )}
                </div>
              ) : (
                <Link
                  href={item.href}
                  className={cn(
                    "flex items-center px-3 py-2 text-ui-control font-medium rounded-sm transition-colors",
                    isActive
                      ? "bg-fw-hover text-fw-heading border-l-2 border-l-fw-accent"
                      : "text-fw-text border-l-2 border-l-transparent hover:bg-fw-hover hover:text-fw-heading"
                  )}
                >
                  <item.icon className={cn(
                    "w-4 h-4 mr-2 shrink-0",
                    isActive ? "text-fw-accent" : "text-fw-muted"
                  )} />
                  <span className="flex-1">{item.title}</span>
                  {item.badge && (
                    <span className="inline-flex items-center px-2 py-1 text-ui-meta font-medium bg-fw-danger/10 text-fw-danger rounded-full">
                      {item.badge}
                    </span>
                  )}
                </Link>
              )}
            </div>
          );
        })}
      </nav>

      {/* Footer */}
      <div className="shrink-0 p-3 border-t border-fw-line">
        <div className="flex items-center space-x-2 text-ui-control text-fw-muted">
          <CheckCircle className="w-4 h-4 text-fw-success" />
          <span>System Online</span>
        </div>
      </div>
    </div>
  );
} 
