"use client";
import {applyConfig, waitForApply} from "@/lib/config-write";

import { useState, useEffect } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { 
  Route, 
  Plus, 
  Edit, 
  Trash2, 
  RefreshCw, 
  CheckCircle, 
  XCircle, 
  AlertTriangle,
  Network,
  Activity,
  ArrowRight,
  Shield
} from "lucide-react";

interface StaticRoute {
  id: string;
  name: string;
  destination: string;
  gateway: string;
  interface: string;
  metric: number;
  status: "active" | "inactive";
  description: string;
  blackhole: boolean;
  monitor: boolean;
  monitor_ip?: string;

}

export default function StaticRoutesPage() {
  const [routes, setRoutes] = useState<StaticRoute[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedRoute, setSelectedRoute] = useState<StaticRoute | null>(null);
  const [isEditDialogOpen, setIsEditDialogOpen] = useState(false);
  const [isAddDialogOpen, setIsAddDialogOpen] = useState(false);
  const [formData, setFormData] = useState<Partial<StaticRoute>>({});

  const endpoint = "/api/sentinel/network?kind=routes";
  const [interfaces,setInterfaces] = useState<{id:string,system_name:string,zone_id:string}[]>([]);
  const [probes,setProbes]=useState<Record<string,string>>({});
  const [revision,setRevision] = useState("");
  const [error,setError] = useState("");
  const [writable,setWritable] = useState(false);
  const [busy,setBusy] = useState(false);
  async function reload() {
    try {
      await waitForApply();
      const response=await fetch(endpoint,{cache:"no-store"});
      const data=await response.json();
      if (!response.ok) throw Error(data.error);
      setRevision(data.revision);
      setProbes(data.probes??{});
      setInterfaces(data.interfaces);
      setRoutes(data.rows.map((r:{id:string,name?:string,destination_cidr:string,enabled:boolean,interface_id:string})=>({
        ...r,name:r.name||r.id,destination:r.destination_cidr,interface:r.interface_id,status:r.enabled?"active":"inactive"
      })));
      setWritable(data.applyAvailable!==false);
      setError(data.applyAvailable===false?"Read-only: update the NGFW route apply API to edit routes.":"");
    } catch(e) {setWritable(false);setError(String(e))}
    finally {setLoading(false)}
  }
  useEffect(()=>{void reload()},[]);
  async function persist(next:StaticRoute[]) {
    if(busy || !writable)return false;
    setBusy(true);
    try {
      const rows=next.map(r=>({id:r.id,name:r.name,destination_cidr:r.destination,gateway:r.blackhole?"":r.gateway,
        interface_id:r.blackhole?"":r.interface,metric:r.metric,enabled:r.status==="active",description:r.description,
        blackhole:!!r.blackhole,monitor:!!r.monitor,monitor_ip:r.monitor?r.monitor_ip:""}));
      const response=await applyConfig(endpoint,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({revision,rows})});
      const result=await response.json();
      if(response.status===409 || response.status>=500) setWritable(false);
      if(!response.ok || !result.success)throw Error(result.error);
      await reload();return true;
    } catch(e){setError(String(e));return false}
    finally {setBusy(false)}
  }

  const handleEdit = (route: StaticRoute) => {
    setSelectedRoute(route);
    setFormData(route);
    setIsEditDialogOpen(true);
  };

  const handleAdd = () => {
    setSelectedRoute(null);
    setFormData({
      status: "active",
      metric: 1,
      blackhole: false,
      monitor: false
    });
    setIsAddDialogOpen(true);
  };

  const handleSave = async () => {
    const row:StaticRoute={id:selectedRoute?.id??crypto.randomUUID(),name:formData.name?.trim()||"",destination:formData.destination?.trim()||"",
      gateway:formData.gateway?.trim()||"",interface:formData.interface||"",metric:formData.metric??1,status:formData.status??"active",
      description:formData.description||"",blackhole:!!formData.blackhole,monitor:!!formData.monitor,monitor_ip:formData.monitor_ip?.trim()};
    if(await persist(selectedRoute?routes.map(r=>r.id===row.id?row:r):[...routes,row])){
      setIsEditDialogOpen(false);setIsAddDialogOpen(false);
    }
  };
  const handleDelete=(id:string)=>{if(window.confirm("Delete this route and apply now?"))void persist(routes.filter(r=>r.id!==id))};
  const handleToggleStatus=(id:string)=>void persist(routes.map(r=>r.id===id?{...r,status:r.status==="active"?"inactive":"active"}:r));

  const getStatusIcon = (status: string) => {
    switch (status) {
      case "active":
        return <CheckCircle className="w-4 h-4 text-fw-success" />;
      case "inactive":
        return <XCircle className="w-4 h-4 text-fw-danger" />;
      default:
        return <AlertTriangle className="w-4 h-4 text-fw-muted" />;
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <RefreshCw className="w-8 h-8 animate-spin text-fw-info" />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {error && <p role="alert">{error}</p>}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold text-fw-heading">Static Routes</h1>
          <p className="text-fw-text mt-1">Configure static routing tables and network paths</p>
        </div>
        <div className="flex items-center space-x-2">
          <Button variant="outline" size="sm" disabled={busy} onClick={reload}>
            <RefreshCw className="w-4 h-4 mr-2" />
            Refresh
          </Button>
          <Button disabled={busy || !writable} onClick={handleAdd}>
            <Plus className="w-4 h-4 mr-2" />
            Add Route
          </Button>
        </div>
      </div>

      {/* Statistics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Route className="w-5 h-5 text-fw-info" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Total Routes</p>
                <p className="text-2xl font-bold text-fw-heading">{routes.length}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <CheckCircle className="w-5 h-5 text-fw-success" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Enabled</p>
                <p className="text-2xl font-bold text-fw-heading">
                  {routes.filter(r => r.status === "active").length}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Shield className="w-5 h-5 text-fw-danger" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Blackhole</p>
                <p className="text-2xl font-bold text-fw-heading">
                  {routes.filter(r => r.blackhole).length}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="flex items-center space-x-2">
              <Activity className="w-5 h-5 text-fw-warning" />
              <div>
                <p className="text-ui-body font-medium text-fw-text">Monitored</p>
                <p className="text-2xl font-bold text-fw-heading">
                  {routes.filter(r => r.monitor).length}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Routes Table */}
      <Card>
        <CardHeader>
          <CardTitle>Static Routes</CardTitle>
          <CardDescription>
            Configure static routing entries and network paths
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-fw-line">
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Route Name</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Destination</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Gateway</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Interface</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Status</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Metric</th>
                  <th className="text-left py-3 px-4 font-medium text-fw-heading">Actions</th>
                </tr>
              </thead>
              <tbody>
                {routes.map((route) => (
                  <tr key={route.id} className="border-b border-fw-line hover:bg-fw-canvas">
                    <td className="py-3 px-4">
                      <div>
                        <div className="font-medium text-fw-heading">{route.name}</div>
                        <div className="text-ui-body text-fw-muted">{route.description}</div>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        <span className="font-medium">{route.destination}</span>
                        {route.blackhole && (
                          <Badge variant="destructive" className="text-ui-meta">
                            Blackhole
                          </Badge>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        <ArrowRight className="w-4 h-4 text-fw-muted" />
                        <span className="font-medium">{route.blackhole ? "—" : route.gateway}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        <Network className="w-4 h-4 text-fw-muted" />
                        <Badge variant="outline">{route.blackhole ? "—" : interfaces.find(i=>i.id===route.interface)?.system_name || route.interface}</Badge>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        {getStatusIcon(route.status)}
                        <Badge 
                          variant={route.status === "active" ? "default" : "secondary"}
                          className="capitalize"
                        >
                          {route.status === "active" ? "Enabled" : "Disabled"}
                        </Badge>
                        {route.monitor && <Badge variant="outline">{probes[route.id]||"Monitored"}</Badge>}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        <span className="font-medium">{route.metric}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="flex items-center space-x-2">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={busy || !writable} onClick={() => handleToggleStatus(route.id)}
                        >
                          {route.status === "active" ? "Disable" : "Enable"}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={busy || !writable} onClick={() => handleEdit(route)}
                        >
                          <Edit className="w-4 h-4" />
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={busy || !writable} onClick={() => handleDelete(route.id)}
                        >
                          <Trash2 className="w-4 h-4" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      {/* Edit/Add Dialog */}
      <Dialog open={isEditDialogOpen || isAddDialogOpen} onOpenChange={setIsEditDialogOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>
              {selectedRoute ? "Edit Static Route" : "Add New Static Route"}
            </DialogTitle>
            <DialogDescription>
              Configure static route parameters and network path
            </DialogDescription>
          </DialogHeader>
          
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-4">
              <div>
                <Label htmlFor="name">Route Name</Label>
                <Input
                  id="name"
                  value={formData.name || ""}
                  onChange={(e) => setFormData({...formData, name: e.target.value})}
                  placeholder="Default Route"
                />
              </div>
              
              <div>
                <Label htmlFor="destination">Destination (CIDR)</Label>
                <Input
                  id="destination"
                  value={formData.destination || ""}
                  onChange={(e) => setFormData({...formData, destination: e.target.value})}
                  placeholder="192.168.1.0/24"
                />
              </div>


              {!formData.blackhole && (
              <div>
                <Label htmlFor="gateway">Gateway</Label>
                <Input
                  id="gateway"
                  value={formData.gateway || ""}
                  onChange={(e) => setFormData({...formData, gateway: e.target.value})}
                  placeholder="192.168.1.254"
                />
              </div>
              )}
            </div>

            <div className="space-y-4">
              {!formData.blackhole && (
              <div>
                <Label htmlFor="interface">Interface</Label>
                <Select value={formData.interface} onValueChange={(value) => setFormData({...formData, interface: value})}>
                  <SelectTrigger>
                    <SelectValue placeholder="Select interface" />
                  </SelectTrigger>
                  <SelectContent>
                    {interfaces.map(i=><SelectItem key={i.id} value={i.id}>{i.system_name} ({i.zone_id})</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              )}


              <div>
                <Label htmlFor="metric">Metric</Label>
                <Input
                  id="metric"
                  type="number"
                  value={formData.metric ?? 1}
                  onChange={(e) => setFormData({...formData, metric: Number(e.target.value)})}
                  min="0"
                  max="4294967295"
                />
                <small className="text-fw-muted">For the same destination, a lower metric is preferred.</small>
              </div>

              <div>
                <div className="flex items-center gap-2 mb-4">
                  <Switch id="route-enabled" checked={formData.status === "active"} onCheckedChange={checked => setFormData({...formData, status: checked ? "active" : "inactive"})} />
                  <Label htmlFor="route-enabled">Enabled</Label>
                </div>
                <Label htmlFor="description">Description</Label>
                <Input
                  id="description"
                  value={formData.description || ""}
                  onChange={(e) => setFormData({...formData, description: e.target.value})}
                  placeholder="Route description"
                />
              </div>
            </div>
          </div>

          {/* Advanced Settings */}
          <div className="space-y-4 border-t pt-4">
            <h3 className="font-medium">Advanced Settings</h3>
            <div className="grid grid-cols-2 gap-4">
              <div className="flex items-center space-x-2">
                <Switch
                  id="blackhole"
                  checked={formData.blackhole}
                  onCheckedChange={(checked) => setFormData({...formData, blackhole: checked})}
                />
                <Label htmlFor="blackhole">Blackhole Route</Label>
              </div>
              
              <div className="flex items-center space-x-2">
                <Switch
                  id="monitor"
                  checked={formData.monitor}
                  onCheckedChange={(checked) => setFormData({...formData, monitor: checked})}
                />
                <Label htmlFor="monitor">Enable Monitoring</Label>
              </div>
            </div>

            {formData.monitor && (
              <div>
                <Label htmlFor="monitor_ip">Monitor IP</Label>
                <Input
                  id="monitor_ip"
                  value={formData.monitor_ip || ""}
                  onChange={(e) => setFormData({...formData, monitor_ip: e.target.value})}
                  placeholder="8.8.8.8"
                />
              </div>
            )}
          </div>

          <DialogFooter>
            {error && <span role="alert">{error}</span>}
            <Button variant="outline" onClick={() => {
              setIsEditDialogOpen(false);
              setIsAddDialogOpen(false);
              setFormData({});
            }}>
              Cancel
            </Button>
            <Button disabled={busy || !writable} onClick={handleSave}>
              {selectedRoute ? "Update" : "Create"} Route
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
} 