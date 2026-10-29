import { contextBridge, ipcRenderer } from 'electron'
import type { EnrollInput, EngineEvent, TeleporterAPI } from '../shared/types'

const api: TeleporterAPI = {
  init: () => ipcRenderer.invoke('app:init'),
  enroll: (input: EnrollInput) => ipcRenderer.invoke('engine:enroll', input),
  unlock: () => ipcRenderer.invoke('engine:unlock'),
  lock: () => ipcRenderer.invoke('engine:lock'),
  cancel: () => ipcRenderer.invoke('engine:cancel'),
  refresh: () => ipcRenderer.invoke('engine:refresh'),
  logout: () => ipcRenderer.invoke('app:logout'),
  getLogs: () => ipcRenderer.invoke('app:get-logs'),
  updateSettings: (patch) => ipcRenderer.invoke('app:update-settings', patch),
  repairHelper: () => ipcRenderer.invoke('app:repair-helper'),
  quit: () => ipcRenderer.invoke('app:quit'),
  copyText: (text: string) => ipcRenderer.invoke('app:copy', text),
  onEvent: (callback: (event: EngineEvent) => void) => {
    const listener = (_event: Electron.IpcRendererEvent, value: EngineEvent) => callback(value)
    ipcRenderer.on('engine:event', listener)
    return () => ipcRenderer.removeListener('engine:event', listener)
  },
}

contextBridge.exposeInMainWorld('teleporter', api)
