import { Laptop, Monitor, MonitorSmartphone, Printer, Server, Smartphone, Speaker, Tablet, Tv } from '@lucide/svelte'

// 只根据已有名称和系统提示匹配，不探测设备。
const hints: [RegExp, typeof Laptop][] = [
  [/ipad|tablet|平板/i, Tablet],
  [/iphone|android|手机|pixel/i, Smartphone],
  [/macbook|laptop|笔记本|thinkpad/i, Laptop],
  [/nas|synology|qnap|存储/i, Server],
  [/电视|apple.?tv|smart.?tv/i, Tv],
  [/printer|打印/i, Printer],
  [/homepod|speaker|音箱/i, Speaker],
  [/desktop|电脑|工作站|windows|macos/i, Monitor],
]

export function deviceIcon(name: string) {
  return hints.find(([match]) => match.test(name))?.[1] ?? MonitorSmartphone
}
