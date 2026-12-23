"use client";

import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { CheckCircle, Bot, Shield, Activity } from "lucide-react";

export default function BotnetProtectionPage() {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-fw-heading">Botnet Protection</h1>
          <p className="text-fw-text mt-1">Detect and block botnet communications</p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Bot className="w-5 h-5 text-fw-danger" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Botnet Connections</p>
                <p className="text-2xl font-bold text-fw-heading">&mdash;</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Shield className="w-5 h-5 text-fw-success" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Connections Blocked</p>
                <p className="text-2xl font-bold text-fw-heading">&mdash;</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Activity className="w-5 h-5 text-fw-info" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Block Rate</p>
                <p className="text-2xl font-bold text-fw-heading">
                  &mdash;
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Botnet Protection Status</CardTitle>
          <CardDescription>Monitoring for botnet command & control communications</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            <div className="flex items-center justify-between p-4 border rounded-sm">
              <div className="flex items-center space-x-3">
                <CheckCircle className="w-5 h-5 text-fw-success" />
                <div>
                  <p className="font-medium">C&C Detection</p>
                  <p className="text-ui-body text-fw-muted">Monitoring command & control servers</p>
                </div>
              </div>
              <Badge variant="default">Active</Badge>
            </div>
            <div className="flex items-center justify-between p-4 border rounded-sm">
              <div className="flex items-center space-x-3">
                <CheckCircle className="w-5 h-5 text-fw-success" />
                <div>
                  <p className="font-medium">DNS Monitoring</p>
                  <p className="text-ui-body text-fw-muted">Blocking malicious DNS requests</p>
                </div>
              </div>
              <Badge variant="default">Active</Badge>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
} 