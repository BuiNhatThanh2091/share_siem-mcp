param([ValidateSet('show','hide','status')]$Mode='status')
$ErrorActionPreference='Stop'
$port=Get-NetTCPConnection -LocalPort 43139 -State Listen
if($port.LocalAddress -ne '127.0.0.1'){throw 'Wrong listener'}
$edge=Get-CimInstance Win32_Process -Filter "ProcessId=$($port.OwningProcess)"
$rawProfilePath = if ($env:SIEM_EDGE_PROFILE_DIR) { $env:SIEM_EDGE_PROFILE_DIR } else { Join-Path $PSScriptRoot 'data/profile' }
$path = [System.IO.Path]::GetFullPath($rawProfilePath)
if($edge.Name -ne 'msedge.exe' -or !$edge.CommandLine.Contains($path)){throw 'Wrong profile'}
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class EdgeWindows {
 delegate bool Visit(IntPtr w,IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(Visit cb,IntPtr l);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr w,out uint pid);
 [DllImport("user32.dll")] static extern int GetClassName(IntPtr w,StringBuilder s,int n);
 [DllImport("user32.dll")] static extern int GetWindowTextLength(IntPtr w);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr w);
 [DllImport("user32.dll")] static extern bool ShowWindowAsync(IntPtr w,int cmd);
 public static int[] Apply(uint pid,string mode) {
 int all=0,visible=0;
 EnumWindows(delegate(IntPtr w, IntPtr unused){
 uint p; GetWindowThreadProcessId(w,out p);
 if(p!=pid)return true;
 var s=new StringBuilder(128); GetClassName(w,s,128);
 if(s.ToString()!="Chrome_WidgetWin_1"||GetWindowTextLength(w)==0)return true;
 all++; if(IsWindowVisible(w)) visible++;
 if(mode!="status")ShowWindowAsync(w,mode=="show"?9:mode=="min"?7:0);
 return true;
 },IntPtr.Zero);
 return new int[]{all,visible};
 }
}
"@
if($Mode -eq 'hide'){[void][EdgeWindows]::Apply($edge.ProcessId,'min'); Start-Sleep -Milliseconds 150}
if($Mode -ne 'status'){[void][EdgeWindows]::Apply($edge.ProcessId,$Mode); Start-Sleep -Milliseconds 300}
$n=[EdgeWindows]::Apply($edge.ProcessId,'status')
@{windows=$n[0];visible=$n[1]}|ConvertTo-Json -Compress

