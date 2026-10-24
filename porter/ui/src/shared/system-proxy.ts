import type { SystemProxyState } from './types'

/** 托盘/概览共用的系统代理状态文案。 */
export function systemProxyStatusText(state: SystemProxyState): string {
  switch (state.phase) {
    case 'active':
      return '已开启'
    case 'installing':
      return '安装组件中'
    case 'enabling':
      return '开启中'
    case 'restoring':
      return '恢复中'
    case 'pending':
      return state.desired ? '待连接' : '已关闭'
    case 'conflict':
      return '存在冲突'
    case 'error':
      return '异常'
    case 'unsupported':
      return '不支持'
    default:
      return '已关闭'
  }
}
