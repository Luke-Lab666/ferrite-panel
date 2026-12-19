// 从 web 目录执行 npm run test:ui。只访问临时回环面板，agent 使用独立根目录、socket 和假执行模式。
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { gzipSync } from 'node:zlib'
import { webkit } from 'playwright'

async function freePort() {
  const server = createServer().listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address()
  await new Promise(resolve => server.close(resolve))
  return port
}

const widths = [320, 375, 390, 430, 768, 820, 920, 1050, 1102, 1280, 1440]
const fake = {
  installed: true, service: { running: true, enabled: true }, backend: 'Running', version: '1.90',
  prefs: { accept_dns: false, accept_routes: false, routes: [], advertise_exit: false, exit_node: null, allow_lan: false },
  local: null, approved: [], peers: [{
    name: '旅行电脑', os: 'linux', ips: ['100.65.1.3', 'fd7a:115c:a1e0::3'], online: true,
    last_seen: null, link: 'direct', exit_option: true, selected: false,
  }],
}
const names = ['MacBook Pro', 'iPhone', '家庭 NAS', '客厅电视', 'iPad', '书房工作站', '激光打印机', '设备-' + 'abcde-'.repeat(15)]
const leases = names.map((hostname, i) => ({
  ip: '192.0.2.' + (15 + i), hostname, mac: '02:0a:10:31:18:0' + i, expires_unix: 20000 + i * 1500,
}))

async function verify(page, origin, password) {
  const faults = []
  const scripts = new Set()
  const calls = new Set()
  const click = name => page.getByRole('button', { name, exact: true }).click()
  // 用按钮之外的单元格检查整行点击区域，避免末行覆盖其他行或表格外的控件。
  const checkRowTargets = async cells => {
    const original = page.viewportSize()
    await cells.nth(1).waitFor()
    for (const width of [390, 1280]) {
      await page.setViewportSize({width, height:844})
      for (const i of [0, 1]) {
        const hit = await cells.nth(i).evaluate(cell => {
          cell.scrollIntoView({block:'center', behavior:'instant'})
          const r = cell.getBoundingClientRect()
          const target = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)
          return target?.closest('button') === cell.closest('tr').querySelector('button')
        })
        assert(hit, `${cells} 在 ${width}px 下第 ${i+1} 行点击位置错误`)
      }
    }
    await page.setViewportSize(original)
  }
  const visit = async (id, label) => {
    await page.evaluate(id => location.hash = id, id)
    await page.locator('.content').getByRole('heading', { name: label, exact: true }).first().waitFor()
  }
  const layout = async (id, sizes = widths) => {
    for (const width of sizes) {
      await page.setViewportSize({ width, height: 844 })
      const result = await page.evaluate(async () => {
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))
        return [...document.querySelectorAll('html, body, body *')].filter(el =>
          el.clientWidth > 4 && el.scrollWidth > el.clientWidth + 2 &&
          !['INPUT', 'TEXTAREA', 'SELECT', 'CANVAS', 'svg'].includes(el.tagName) &&
          getComputedStyle(el).display !== 'inline' && !el.closest('[aria-hidden=true]')
        ).map(el => [el.tagName, String(el.className).slice(0, 60), el.clientWidth, el.scrollWidth])
      })
      assert.deepEqual(result, [], `${id} 在 ${width}px 发生横向溢出：${JSON.stringify(result)}`)
    }
  }
  // 使用回环样本核对两种主题。截屏仅在指定输出目录时生成。
  const review = async id => {
    const original = page.viewportSize()
    const scheme = await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
    for (const colorScheme of ['light','dark']) {
      await page.emulateMedia({colorScheme})
      await page.waitForSelector('html[data-theme='+colorScheme+']')
      await layout(id+' '+colorScheme)
      if (process.env.FERRITE_LAYOUT_PREVIEW) {
        for (const width of [390,1440]) {
          await page.setViewportSize({width,height:width===390?844:960})
          await page.evaluate(()=>window.scrollTo(0,0))
          await page.screenshot({path:join(process.env.FERRITE_LAYOUT_PREVIEW,id+'-'+colorScheme+'-'+width+'.png')})
        }
      }
    }
    await page.emulateMedia({colorScheme:scheme})
    await page.setViewportSize(original)
  }
  page.setDefaultTimeout(8000)
  page.on('pageerror', err => faults.push(err.message))
  page.on('request', req => {
    const { pathname } = new URL(req.url())
    calls.add(pathname)
    if (pathname.endsWith('.js')) scripts.add(pathname)
  })
  await page.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort())
  await page.goto(origin)
  await page.getByRole('button', { name: '登录', exact: true }).waitFor()
  await layout('登录', [320, 390])
  // 首个管理员必须先完成改密和恢复码保存，后续登录不能再次强制进入向导。
  const login = await page.request.post(origin+'/api/auth/login',{data:{username:'admin',password}})
  assert.equal(login.status(),200)
  const currentPassword = randomBytes(24).toString('hex')
  await page.reload()
  await page.getByLabel('新密码（至少 10 位）',{exact:true}).fill(currentPassword)
  await page.getByLabel('再输一次新密码',{exact:true}).fill(currentPassword)
  await click('修改密码')
  await page.getByRole('heading',{name:'保存恢复码'}).waitFor()
  const proceed=page.getByRole('button',{name:'我已保存，继续'})
  assert(await proceed.isDisabled())
  assert(![...scripts].some(name=>name.includes('/Setup-')))
  const download = page.waitForEvent('download')
  await click('下载')
  await (await download).delete()
  await proceed.click()
  await page.getByRole('heading',{name:'安装向导',exact:true}).waitFor()
  await page.getByText('本机回环 · HTTP',{exact:true}).waitFor()
  assert(!calls.has('/api/overview/stream')&&!calls.has('/api/wan/status')&&!calls.has('/api/lan/interfaces'))
  assert(![...scripts].some(name=>name.includes('/Help-')))
  await review('setup')
  await page.getByRole('link',{name:'跳过向导'}).click()
  await page.locator('.traffic .plot svg').waitFor()
  scripts.clear()
  calls.clear()
  await page.reload()
  await page.locator('.traffic .plot svg').waitFor()
  await page.getByText('已登录', { exact: true }).first().waitFor()
  assert(!calls.has('/api/tailscale/status') && !calls.has('/api/lan/leases'))
  assert(calls.has('/api/tailscale/summary') && calls.has('/api/lan/lease-count'))
  const chartLoaded = () => [...scripts].some(name => name.includes('/echarts-'))
  assert(!chartLoaded())
  assert(![...scripts].some(path=>path.includes('/Setup-')||path.includes('/Help-')))
  assert(!calls.has('/api/traffic/status') && ![...scripts].some(k => k.includes('/Traffic-')))
  assert(!calls.has('/api/dns/listeners'))
  assert(!calls.has('/api/maintenance/router') && ![...scripts].some(k=>k.includes('/RouterStatus-')))
  assert.equal(await page.getByRole('link',{name:'路由状态'}).getAttribute('href'),'#router')
  assert(!calls.has('/api/firewall/rule-stats'))
  assert(![...calls].some(path => path.startsWith('/api/storage/')) && ![...scripts].some(k => k.includes('/Storage-')))
  assert(![...calls].some(path => path.startsWith('/api/tls/sites')))
  assert(!calls.has('/api/auth/sessions') && ![...scripts].some(k=>k.includes('/Account-')))
  assert(!calls.has('/api/maintenance/status') && ![...scripts].some(name => name.includes('/Maintenance-')))
  const bytes = [...scripts].reduce((n, path) => n + gzipSync(readFileSync('dist' + path)).length, 0)
  assert(bytes > 0 && bytes <= 80 * 1024, '总览首屏 JS gzip 超过 80 KiB 预算')
  console.log('总览首屏 JS，gzip 字节数', bytes)
  await click('1 分钟')
  await page.locator('.plot[aria-label*="60 秒"]').waitFor()
  await click('详细图表')
  await page.locator('canvas').first().waitFor()
  assert(chartLoaded())
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { value: true, configurable: true })
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.waitForSelector('canvas', { state: 'detached' })
  await page.evaluate(() => {
    delete document.hidden
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.locator('canvas').first().waitFor()
  await click('简洁图表')
  await review('overview')
  await page.setViewportSize({width:390,height:844})
  assert.deepEqual(await page.locator('.rail>a:visible').allTextContents().then(a=>a.map(x=>x.trim())), ['总览','设备','网络','应用'])
  await click('更多')
  assert.equal(await page.locator('.more a:visible').count(),6)
  await page.keyboard.press('Escape')
  await page.locator('summary').click()
  await layout('网络总览')
  assert.equal(await page.locator('.rail>a').count(), 10)
  {
    const writes = []
    const requests = []
    const watch = r=>{
      const url=new URL(r.url())
      if(url.origin!==origin)writes.push('external')
      if(!url.pathname.startsWith('/api/'))return
      requests.push(url.pathname)
      if(r.method()!=='GET')writes.push(url.pathname)
    }
    page.on('request',watch)
    const ports=['mgmt0','wan0','lan0','lan1']
    const interfaces='**/api/lan/interfaces'
    let changed=false
    let unavailable=true
    await page.route(interfaces,r=>r.fulfill(unavailable?{status:503,json:{message:'暂时不可用'}}:{json:{interfaces:ports,wan_iface:null}}))
    await page.route('**/api/wan/interfaces',r=>r.fulfill({json:changed?ports.slice(1):ports}))
    await visit('system','系统设置')
    await page.locator('.setting[href="#setup"]').click()
    const next=()=>page.getByRole('link',{name:'下一步',exact:true}).click()
    await next()
    await page.getByText('读取失败，请重试',{exact:true}).waitFor()
    unavailable=false
    await click('重新读取本机状态')
    await click('规划网口')
    await page.getByLabel('保留管理口',{exact:true}).selectOption('mgmt0')
    await page.getByLabel('上网口（WAN）',{exact:true}).selectOption('mgmt0')
    await page.getByRole('checkbox',{name:'lan0'}).check()
    await page.getByText('同一网口不能同时承担多个角色。').waitFor()
    assert(await page.getByRole('button',{name:'前往 WAN 表单'}).isDisabled())
    await page.getByLabel('上网口（WAN）',{exact:true}).selectOption('wan0')
    await page.getByLabel('上网方式',{exact:true}).selectOption('pppoe')
    await review('setup-network')
    changed=true
    await click('前往 WAN 表单')
    await page.getByText('网口清单有变化，请重新核对接线。').waitFor()
    assert.equal(await page.getByRole('button',{name:'填入规划'}).count(),0)
    changed=false
    await page.getByRole('link',{name:'返回安装向导'}).click()
    await click('前往 WAN 表单')
    await page.getByRole('button',{name:'填入规划'}).waitFor()
    assert.notEqual(await page.getByLabel('WAN 网卡').inputValue(),'wan0')
    await page.getByLabel('WAN 网卡').selectOption('lan1')
    await page.getByText('已手动选择网口，未覆盖当前输入。').waitFor()
    assert.equal(await page.getByRole('button',{name:'填入规划'}).count(),0)
    await page.getByRole('link',{name:'返回安装向导'}).click()
    await click('前往 WAN 表单')
    await click('填入规划')
    assert.equal(await page.getByLabel('WAN 网卡').inputValue(),'wan0')
    assert.equal(await page.getByLabel('上网方式').inputValue(),'pppoe')
    await page.getByRole('link',{name:'返回安装向导'}).click()
    await click('前往 LAN 表单')
    await click('填入规划')
    assert(await page.getByRole('checkbox',{name:'lan0'}).isChecked())
    assert(!await page.getByRole('checkbox',{name:'mgmt0'}).isChecked())
    await page.getByRole('link',{name:'返回安装向导'}).click()
    await page.route('**/api/wan/config',r=>r.fulfill({json:{
      config:{mode:'dhcp',iface:'lan1',use_dns:true,send_hostname:true},password_set:false,revision:'existing',
    }}))
    await click('前往 WAN 表单')
    await page.getByText('已有配置，请在下方核对原设置。').waitFor()
    assert.equal(await page.getByRole('button',{name:'填入规划'}).count(),0)
    assert.equal(await page.getByLabel('WAN 网卡').inputValue(),'lan1')
    await page.goBack()
    await page.getByRole('heading',{name:'安装向导'}).waitFor()
    await click('清除规划')
    await next()
    await page.getByText('自动通知已关闭',{exact:true}).waitFor()
    await page.getByText('无启用记录',{exact:true}).waitFor()
    await layout('隐私默认关闭')
    await next()
    await page.getByText(/自动备份已关闭/).waitFor()
    await layout('备份与救援')
    assert(!requests.some(path=>path.includes('/quality')||path.includes('/docker/')||path.includes('/storage/')))
    await page.getByRole('link',{name:'完成向导'}).click()
    await page.locator('.traffic .plot svg').waitFor()
    await visit('system','系统设置')
    await page.locator('.setting[href="#help"]').click()
    await page.getByRole('heading',{name:'帮助与救援',exact:true}).waitFor()
    const help = page.locator('main.help')
    await help.locator('summary').evaluateAll(nodes=>nodes.forEach(el=>el.click()))
    await review('help')
    const q=help.getByLabel('搜索帮助')
    await q.fill('doctor')
    assert.equal(await help.locator('details').count(),1)
    await q.fill('no-results-expected')
    await click('清空搜索')
    assert(await help.locator('details').count()>=8)
    await page.unroute('**/api/wan/config')
    await page.unroute('**/api/wan/interfaces')
    await page.unroute(interfaces)
    page.off('request',watch)
    assert.deepEqual(writes,[])
    console.log('管理员首次向导、规划冲突、预填隔离、隐私默认值和离线帮助通过')
  }
  await page.route('**/api/lan/leases', r => r.fulfill({ json: { leases, server_now_unix: 10000 } }))
  // 临时 panel 和 agent 同时启动，首轮采样可能要等到下一次刷新。
  for (let i=0;i<40;i++) {
    const sample=await (await page.request.get(origin+'/api/traffic/status')).json()
    if (sample.rows.some(row=>row.mac===leases[0].mac)) break
    await delay(500)
  }
  await visit('devices', '设备')
  await page.getByRole('button', { name: '查看 MacBook Pro' }).waitFor()
  await page.getByLabel('搜索设备').fill('NAS')
  assert.equal(await page.locator('.device-list tbody tr').count(), 1)
  await page.getByLabel('搜索设备').fill('')
  await click('Tailscale')
  await page.getByText('旅行电脑', { exact: true }).first().waitFor()
  await page.locator('.tab').first().click()
  await page.getByRole('button', { name: '查看 MacBook Pro' }).waitFor()
  await review('devices')
  await page.getByRole('button',{name:'IP 地址',exact:true}).click()
  await page.locator('.device-list tbody tr:first-child').getByText(leases.at(-1).ip,{exact:true}).waitFor()
  await page.getByRole('button',{name:'IP 地址',exact:true}).click()
  await page.setViewportSize({ width: 320, height: 780 })
  await click('查看 MacBook Pro')
  await page.getByRole('dialog').waitFor()
  await layout('设备详情', [320, 375])
  await page.getByLabel('设备别名').fill('客厅电脑')
  await click('保存别名')
  await click('查看 客厅电脑')
  await page.getByText('手动别名',{exact:true}).waitFor()
  await page.getByLabel('设备别名').clear()
  await click('保存别名')
  await page.getByRole('button',{name:'查看 MacBook Pro'}).waitFor()
  // 短暂缺名、未上报、本地管理地址分别对应历史名、厂商提示和独立尾号。
  const fixtures=[
    {...leases[0],hostname:null},
    {...leases[1],hostname:null,mac:'00:11:22:aa:bb:cc'},
    {...leases[2],hostname:null},
    {...leases[3],hostname:'电视_1'},
  ]
  const namesOnly=r=>r.fulfill({json:{leases:fixtures,server_now_unix:10000}})
  const nameStats=r=>r.fulfill({json:{rows:[
    {mac:fixtures[0].mac,hostname:'last_name',named_lease:false,alias:''},
    {mac:fixtures[1].mac,hostname:null,alias:'',vendor:'Example Industries'},
    {mac:fixtures[2].mac,hostname:null,alias:'',vendor:'Wrong Vendor'},
  ]}})
  await page.route('**/api/lan/leases',namesOnly)
  await page.route('**/api/traffic/status',nameStats)
  await click('刷新设备')
  await click('查看 last_name')
  await page.getByText('同一 MAC 的历史名称',{exact:true}).waitFor()
  await click('关闭详情')
  await click('查看 Example Industries · AABBCC')
  await page.getByText('网卡厂商与 MAC 尾号',{exact:true}).waitFor()
  await layout('未上报主机名的设备',[320,375,768,1280])
  await click('关闭详情')
  await page.getByRole('button',{name:'查看 私有地址设备 · 311802'}).waitFor()
  await page.getByRole('button',{name:'查看 电视_1'}).waitFor()
  await page.unroute('**/api/traffic/status',nameStats)
  await page.unroute('**/api/lan/leases',namesOnly)
  await click('刷新设备')
  await page.getByRole('button',{name:'查看 MacBook Pro'}).waitFor()
  await page.setViewportSize({width:320,height:780})
  await click('下一页')
  await layout('长设备名', [320, 375, 430])
  await click('更多')
  await page.locator('.more a[href="#system"]').click()
  await page.getByRole('heading', { name: '系统设置' }).waitFor()
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.waitForSelector('html[data-theme=dark]')
  await click('浅色')
  await page.reload()
  await page.waitForSelector('html[data-theme=light]')
  await click('跟随系统')
  await page.waitForSelector('html[data-theme=dark]')
  await review('system')
  for (const [id, label] of [['network','网络设置'], ['services','服务设置'], ['security','安全设置']]) {
    await visit(id, label)
    await review(id)
  }

  // 各浏览器上下文只连接本次临时面板，验证按设备退出后其他会话仍可用。
  const contexts=[]
  try {
    const otherLogin=async userAgent=>{
      const ctx=await page.context().browser().newContext({ userAgent })
      contexts.push(ctx)
      const r=await ctx.request.post(origin+'/api/auth/login',{data:{username:'admin',password:currentPassword}})
      assert.equal(r.status(),200)
      return ctx
    }
    const tablet=await otherLogin('Mozilla/5.0 (iPad; CPU OS 16_0 like Mac OS X) Safari/605')
    const laptop=await otherLogin('Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Edg/130.0')
    await visit('account','登录会话')
    const sessions=page.getByRole('list',{name:'有效登录'})
    await sessions.getByText('当前会话',{exact:true}).waitFor()
    assert.equal(await sessions.getByRole('listitem').count(),3)
    assert.equal(await sessions.getByRole('button').count(),2)
    await layout('登录会话')
    if(process.env.FERRITE_UI_PREVIEW){
      for(const width of [375,1280]){
        await page.setViewportSize({width,height:900})
        await page.emulateMedia({colorScheme:width===375?'dark':'light'})
        await page.waitForSelector('html[data-theme='+(width===375?'dark':'light')+']')
        await page.locator('.logins').screenshot({path:join(process.env.FERRITE_UI_PREVIEW,'logins-'+width+'.png')})
      }
      await page.emulateMedia({colorScheme:'dark'})
    }
    const single=sessions.getByRole('button',{name:/退出会话 Safari · iPadOS/})
    await single.click()
    const dialog=page.getByRole('dialog',{name:'退出指定会话'})
    await dialog.getByLabel('当前管理员密码').fill('deliberately-wrong')
    await dialog.getByRole('button',{name:'确认退出'}).click()
    await dialog.getByRole('alert').waitFor()
    assert.equal(await dialog.getByLabel('当前管理员密码').inputValue(),'')
    assert.equal((await tablet.request.get(origin+'/api/auth/me')).status(),200)
    await layout('退出会话复核',[320,390,768])
    await dialog.getByRole('button',{name:'取消'}).click()
    await single.click()
    await dialog.getByLabel('当前管理员密码').fill(currentPassword)
    await dialog.getByRole('button',{name:'确认退出'}).click()
    await page.getByText(/已退出 1 个其他会话/).waitFor()
    assert.equal((await tablet.request.get(origin+'/api/auth/me')).status(),401)
    assert.equal((await laptop.request.get(origin+'/api/auth/me')).status(),200)
    const mobile=await otherLogin('Mozilla/5.0 (Linux; Android 13) Chrome/130.0 SamsungBrowser/24.0')
    await click('刷新登录会话')
    await sessions.getByText('Samsung Internet · Android',{exact:true}).waitFor()
    await layout('窄屏长浏览器名',[320,375,430])
    await click('退出所有其他会话')
    const batch=page.getByRole('dialog',{name:'退出所有其他会话'})
    await batch.getByLabel('当前管理员密码').fill(currentPassword)
    await batch.getByRole('button',{name:'确认退出'}).click()
    await page.getByText(/已退出 2 个其他会话/).waitFor()
    await page.getByText('没有其他有效会话',{exact:true}).waitFor()
    for(const ctx of [laptop,mobile])assert.equal((await ctx.request.get(origin+'/api/auth/me')).status(),401)
    assert.equal((await page.request.get(origin+'/api/auth/me')).status(),200)
    await page.reload()
    await page.getByText('没有其他有效会话',{exact:true}).waitFor()
    console.log('登录会话、多浏览器复核、单独退出、批量退出与当前登录保留通过')
  }finally{
    await Promise.all(contexts.map(c=>c.close()))
  }
  assert(!calls.has('/api/auth/accounts') && ![...scripts].some(k=>k.includes('/Access-')))
  await visit('access','账号与权限')
  await page.getByText('还没有只读账号',{exact:true}).waitFor()
  await layout('只读账号列表')
  await click('新增只读账号')
  const manage=page.getByRole('dialog')
  const username='viewer-'+randomBytes(12).toString('hex')
  const temporary=randomBytes(20).toString('hex')
  const personal=randomBytes(20).toString('hex')
  const sources='127.0.0.1\n2001:db8:1234:5678:1234:5678:1234:5678'
  const saveAccess=async ()=>{
    await manage.getByLabel('当前管理员密码').fill(currentPassword)
    await manage.getByRole('button',{name:'确认保存',exact:true}).click()
    await manage.waitFor({state:'hidden'})
  }
  await manage.getByLabel('只读账号名',{exact:true}).fill(username)
  await manage.getByLabel('临时密码',{exact:true}).fill(temporary)
  await manage.getByLabel('确认临时密码',{exact:true}).fill(temporary)
  assert(await manage.getByLabel('限制访问来源').isChecked())
  await manage.getByLabel('允许的 IP 或网段').fill(sources)
  await layout('新增只读账号',[320,375,430,768,1440])
  await saveAccess()
  await page.getByText('待改密',{exact:true}).waitFor()
  await layout('只读账号与长来源')
  if(process.env.FERRITE_UI_PREVIEW){
    for(const width of [375,1280]){
      await page.setViewportSize({width,height:900})
      await page.emulateMedia({colorScheme:width===375?'dark':'light'})
      await page.waitForSelector('html[data-theme='+(width===375?'dark':'light')+']')
      await page.locator('.access').screenshot({path:join(process.env.FERRITE_UI_PREVIEW,'access-'+width+'.png')})
    }
    await page.emulateMedia({colorScheme:'dark'})
  }
  const viewer=await page.context().browser().newContext({viewport:{width:375,height:844}})
  try {
    const v=await viewer.newPage()
    v.setDefaultTimeout(8000)
    const viewerCalls=new Set()
    v.on('pageerror',err=>faults.push(err.message))
    v.on('request',r=>{const path=new URL(r.url()).pathname;if(path.startsWith('/api/'))viewerCalls.add(path)})
    await v.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort())
    await v.goto(origin+'/#access')
    await v.getByLabel('用户名',{exact:true}).fill(username)
    await v.getByLabel('密码',{exact:true}).fill(temporary)
    await v.getByRole('button',{name:'登录',exact:true}).click()
    await v.getByLabel('新密码（至少 10 位）',{exact:true}).fill(personal)
    await v.getByLabel('再输一次新密码',{exact:true}).fill(personal)
    await v.getByRole('button',{name:'修改密码',exact:true}).click()
    await v.getByRole('heading',{name:'网络总览',exact:true}).waitFor()
    await v.locator('.traffic .plot svg').waitFor()
    assert.equal(await v.locator('.rail>a').count(),2)
    assert.equal(await v.locator('a[href="#bark"],a[href="#logs"],a[href="#network"],a[href="#apps"],a[href="#storage"]').count(),0)
    for(const width of widths){
      await v.setViewportSize({width,height:844})
      assert(await v.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
    }
    await v.locator('.rail>a[href="#account"]').click()
    await v.getByText('当前会话',{exact:true}).waitFor()
    assert.equal(await v.getByRole('heading',{name:'Passkey'}).count(),0)
    assert.equal(await v.getByRole('button',{name:'修改用户名'}).count(),0)
    await v.setViewportSize({width:320,height:780})
    await v.getByRole('button',{name:'修改密码',exact:true}).click()
    assert(await v.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
    const changedPassword=randomBytes(20).toString('hex')
    await v.getByLabel('当前密码',{exact:true}).fill(personal)
    await v.getByLabel('新密码（至少 10 位）',{exact:true}).fill(changedPassword)
    await v.getByLabel('再输一次新密码',{exact:true}).fill(changedPassword)
    await v.getByRole('button',{name:'保存新密码'}).click()
    await v.getByText('密码已修改，其他会话已退出。',{exact:true}).waitFor()
    for(const key of ['setup','setup/network','help','router']) {
      await v.goto(origin+'/#'+key)
      await v.getByRole('heading',{name:'网络总览'}).waitFor()
      assert.equal(await v.locator('main.setup,main.help,main.router').count(),0)
    }
    await v.goto(origin+'/#firewall')
    await v.getByRole('heading',{name:'网络总览'}).waitFor()
    await v.goto(origin+'/#apps')
    await v.getByRole('heading',{name:'网络总览'}).waitFor()
    await v.goto(origin+'/#storage')
    await v.getByRole('heading',{name:'网络总览'}).waitFor()
    await v.goto(origin+'/#nas')
    await v.getByRole('heading',{name:'网络总览'}).waitFor()
    const allowed=['auth/me','auth/login','auth/change-password','auth/sessions','overview/info','overview/stream']
    assert.deepEqual([...viewerCalls].filter(x=>!allowed.includes(x.slice(5))),[])
    await click('刷新')
    await page.getByText(/1 个有效会话/).waitFor()
    await click('访问来源')
    await manage.getByLabel('允许的 IP 或网段').fill('127.0.0.1')
    await saveAccess()
    await page.getByText(/0 个有效会话/).waitFor()
    assert.equal((await viewer.request.get(origin+'/api/auth/me')).status(),401)
    await v.reload()
    await v.getByRole('button',{name:'登录',exact:true}).waitFor()
    await click('停用')
    await saveAccess()
    await page.getByText('已停用',{exact:true}).waitFor()
    await click('启用')
    await saveAccess()
    await page.getByText('已启用',{exact:true}).waitFor()
    await click('重置密码')
    await manage.getByLabel('临时密码',{exact:true}).fill(temporary)
    await manage.getByLabel('确认临时密码',{exact:true}).fill(temporary)
    await saveAccess()
    await page.getByText('待改密',{exact:true}).waitFor()
    await click('删除')
    await manage.getByLabel('当前管理员密码').fill(currentPassword)
    assert(await manage.getByRole('button',{name:'确认删除'}).isDisabled())
    await manage.getByLabel('输入账号名确认删除').fill(username)
    await manage.getByRole('button',{name:'确认删除'}).click()
    await page.getByText('还没有只读账号',{exact:true}).waitFor()
    assert.equal((await page.request.get(origin+'/api/auth/me')).status(),200)
    console.log('账号来源、只读总览、强制改密、停用、重置、删除及管理员保留通过')
  } finally { await viewer.close() }
  assert(!calls.has('/api/guest/status') && ![...scripts].some(k=>k.includes('/Guest-')))
  await visit('guest','访客网络')
  const guestSwitch=page.getByLabel('启用访客网络',{exact:true})
  await guestSwitch.check()
  await page.getByLabel('接入端口').selectOption('lan1')
  await page.getByLabel('VLAN ID').fill('33')
  await page.getByLabel('公网 DNS',{exact:true}).fill('1.1.1.1')
  await layout('访客地址池')
  const guestApply=async (save=true)=>{
    if(save) {
      await click('保存草稿')
      await page.getByText(/访客草稿已保存/).waitFor()
    }
    await click('预览访客变更')
    await page.getByRole('heading',{name:'变更预览'}).waitFor()
    await layout('访客预览',[320,375,768,1440])
    await click('应用访客变更')
    const confirm=page.getByRole('dialog',{name:'确认访客变更'})
    assert(await confirm.getByRole('button',{name:'确认应用'}).isDisabled())
    await confirm.getByLabel('当前管理员密码').fill(currentPassword)
    await confirm.getByRole('checkbox').check()
    await layout('访客复核',[320,390])
    await click('确认应用')
    await page.getByRole('heading',{name:'检查管理入口与访客连接'}).waitFor()
  }
  assert(!calls.has('/api/guest/apply'))
  await guestApply()
  await layout('访客待确认')
  await click('立即退回')
  await page.getByText('已退回，访客草稿保留。',{exact:true}).waitFor()
  await guestApply(false)
  await click('确认保留')
  await page.getByText(/已确认保留访客网络变更/).waitFor()
  await page.reload()
  await page.getByText('lan1 · VLAN 33',{exact:true}).waitFor()
  await layout('访客运行状态')
  await guestSwitch.uncheck()
  await guestApply()
  await click('确认保留')
  await page.getByText(/已确认保留访客网络变更/).waitFor()
  assert(!(await guestSwitch.isChecked()))
  console.log('访客网络编辑、预览、复核、退回、保留与停用检查通过')

  assert(!calls.has('/api/routing/status') && ![...scripts].some(k=>k.includes('/Routing-')))
  await visit('routing','静态与策略路由')
  await click('添加静态路由')
  await page.getByLabel('目标 IP 或网段').fill('10.20.0.0/16')
  await page.getByLabel('下游网关',{exact:true}).fill('192.0.2.2')
  await click('添加策略路由')
  await page.getByLabel('来源 IP 或网段').fill('192.0.2.9')
  await page.getByLabel('目标 IP 或网段').nth(1).fill('10.20.1.0/24')
  await page.getByLabel('下游网关',{exact:true}).nth(1).fill('192.0.2.3')
  await page.getByLabel('来源终端').fill('192.0.2.9')
  await page.getByLabel('查询目标').fill('10.20.1.8')
  await click('查询路径')
  await page.getByText('匹配网关 192.0.2.3',{exact:true}).waitFor()
  await layout('路由与路径查询')
  await click('保存草稿')
  await page.getByText(/路由草稿已保存/).waitFor()
  assert(!calls.has('/api/routing/apply'))
  const routeApply=async ()=>{
    await click('预览路由变更')
    await page.getByRole('heading',{name:'路由变更预览'}).waitFor()
    await layout('路由预览',[320,375,768,1440])
    await click('应用路由变更')
    const confirm=page.getByRole('dialog',{name:'确认路由变更'})
    assert(await confirm.getByRole('button',{name:'确认应用'}).isDisabled())
    await confirm.getByLabel('当前管理员密码').fill(currentPassword)
    await confirm.getByRole('checkbox').check()
    await layout('路由复核',[320,390])
    await click('确认应用')
    await page.getByRole('heading',{name:'确认主网与下游连接'}).waitFor()
  }
  await routeApply()
  await layout('路由运行状态')
  await click('立即退回')
  await page.getByText('已退回路由，草稿保留。',{exact:true}).waitFor()
  await routeApply()
  await click('确认保留')
  await page.getByText(/已确认保留路由变更/).waitFor()
  await page.reload()
  await page.getByText('经 192.0.2.3',{exact:true}).waitFor()
  await click('删除第 2 条路由')
  await click('删除第 1 条路由')
  await click('保存草稿')
  await page.getByText(/路由草稿已保存/).waitFor()
  await routeApply()
  await click('确认保留')
  await page.getByText(/已确认保留路由变更/).waitFor()
  assert.equal(await page.locator('.route-row').count(),0)
  console.log('静态和策略路由、离线匹配、手动退回、确认及停用通过')

  // 填写编辑行以覆盖条件渲染的表单，不向代理或外部服务提交任何变更。
  await page.route('**/api/ddns/status', r => r.fulfill({ json: {
    interval_min: 5, tick_ms: 30000, server_now_ms: Date.now(), entries: [
      { name:'模拟记录', provider:'测试', enabled:false, fqdn:'router.example.test', families:[] },
    ],
  } }))
  await page.route('**/api/ddns/history?*', r => r.fulfill({ json: [
    { at_ms:Date.now(), family:'v6', result:'unchanged', address:'2001:db8::3', message:'abc'.repeat(60) },
  ] }))
  await page.route('**/api/wan/config', r => r.fulfill({ json: {
    config:{ mode:'dhcp', iface:'test0', use_dns:true, send_hostname:true }, password_set:false, revision:'test',
  } }))
  await page.route('**/api/wan/status', r => r.fulfill({ json: {
    agent_available:true, agent_busy:false, firewall_active:false, pending:null, other_pending:null, last:null,
    has_saved:true, has_applied:false, unapplied_changes:true, compared_with:'disk', server_now_ms:Date.now(),
  } }))
  await page.route('**/api/wan/preview', r => r.fulfill({ json: {
    issues:[], diff:[{file:'network', diff:'+Address='+'abc'.repeat(100)}], diff_base:'disk',
    checks:[], agent_available:true, agent_error:null,
  } }))
  for (const [id, title] of [
    ['wan','互联网'],['lan','LAN 局域网与 DHCP'],['dns','DNS 与本地域名'],['ipv6','IPv6'],
    ['firewall','防火墙与端口转发'],['ddns','动态域名（DDNS）'],['bark','Bark 通知'],
    ['tailscale','Tailscale'],['https','HTTPS'],['account','Passkey'],['logs','日志'],
  ]) {
    await visit(id, title)
    switch (id) {
      case 'wan': {
        await click('预览变更')
        await page.locator('pre').first().waitFor()
        await click('应用')
        const dialog = page.getByRole('dialog')
        const apply = dialog.getByRole('button', { name:'应用', exact:true })
        await dialog.getByTestId('wan-no-firewall').waitFor()
        await dialog.getByLabel('我已了解，这会改动网络').check()
        assert(await apply.isDisabled())
        await dialog.getByLabel('当前管理员密码').fill(currentPassword)
        assert(await apply.isDisabled())
        await dialog.getByLabel('入站过滤由其他工具负责，我已核实').check()
        assert(await apply.isEnabled())
        await dialog.getByLabel('当前管理员密码').clear()
        assert(await apply.isDisabled())
        await layout('确认弹窗', [320, 390])
        await page.setViewportSize({ width:740, height:330 })
        await dialog.getByRole('button', { name:'取消' }).click()
        assert(!calls.has('/api/wan/apply'))
        const mode=page.getByRole('combobox',{name:'上网方式'})
        await mode.selectOption('static')
        await layout('静态上网配置',[320,390,768,1280])
        await mode.selectOption('pppoe')
        await page.locator('[data-testid=wan-modem] select').selectOption('static')
        await page.getByLabel('光猫网段里的本机地址').fill('192.168.1.2/24')
        await mode.selectOption('dhcp')
        await mode.selectOption('pppoe')
        assert.equal(await page.getByLabel('光猫网段里的本机地址').inputValue(),'192.168.1.2/24')
        assert(!calls.has('/api/wan/apply') && !calls.has('/api/wan/save'))
        break
      }
      case 'lan':
        await page.getByLabel('启用 DHCP', {exact:true}).check()
        await click('添加')
        await page.locator('[data-testid=static-leases] input').first().waitFor()
        break
      case 'dns': {
        const card=page.getByRole('region',{name:'本机 DNS 监听'})
        await card.getByText(/检测到 AdGuard Home/).waitFor()
        assert.equal(await card.getByText('AdGuard Home',{exact:true}).count(),2)
        await click('添加后台入口')
        const endpoint=card.getByLabel('AdGuard Home 后台地址')
        await endpoint.fill('https://user:example@dns.example.org/')
        await click('保存入口')
        await card.getByRole('alert').waitFor()
        assert.equal(await card.getByRole('link').count(),0)
        await endpoint.fill('https://dns.example.org:8443')
        await layout('DNS 监听与原后台入口',[320,375,768,1440])
        await click('保存入口')
        await page.reload()
        const link=page.getByRole('link',{name:'打开 AdGuard Home'})
        await link.waitFor()
        assert.equal(await link.getAttribute('href'),'https://dns.example.org:8443')
        assert.equal(await link.getAttribute('rel'),'noopener noreferrer')
        await click('修改入口')
        await click('移除入口')
        await click('刷新监听')
        await page.getByRole('button',{name:'添加后台入口'}).waitFor()
        assert.equal(await link.count(),0)
        assert(![...calls].some(k=>k.startsWith('/api/adguard')||k.startsWith('/control/')))
        assert(!calls.has('/api/dns/apply')&&!calls.has('/api/dns/save'))
        console.log('本机 DNS 只读监听与本地后台入口校验通过')
        await click('添加')
        await page.getByLabel('第 1 条名字').fill('a'.repeat(57))
        break
      }
      case 'ipv6': await click('添加设备'); break
      case 'firewall': {
        const card = page.getByRole('region',{name:'规则命中统计'})
        const setting = card.getByRole('checkbox')
        assert(!await setting.isChecked())
        assert(!calls.has('/api/firewall/rule-stats'))
        await click('查看统计')
        await card.getByText(/当前未启用/).waitFor()
        await layout('未开启规则统计',[320,375,768])
        await setting.check()
        await card.getByText(/当前未启用/).waitFor()
        const count = packets => ({packets,bytes:packets*72})
        const series = length => Array.from({length},(_,i) => {
          const n = i===0 ? 0 : ((i*17)%11+1)
          return {input:count(n*32),forward:count(n*4),dnat:count(n),seconds:i ? 3600 : 0}
        })
        const row = (chain,tag,n,idle=false) => ({chain,tag,...count(n*120),today:count(n),week:count(n*5),idle})
        const rows = [
          row('input','default',2304),row('forward','default',288),row('input','open tcp 443',170),
          row('prerouting','dnat tcp 42000 192.0.2.2:42001',72),row('input','open udp 41002',0,true),
          row('forward','v6 tcp 12345678abcdef00 '+Array.from({length:16},(_,i)=>50100+i).join(','),58),
          row('input','invalid',19),row('forward','mss',102),row('postrouting','masq br-lan',34),
          row('forward','target tcp 192.0.2.2:42001',70),
        ]
        const report = {enabled:true,simulated:true,at:Date.UTC(2026,11,18,4,30)/1000,write_error:false,
          rows,days:series(7),hours:series(13)}
        await page.route('**/api/firewall/rule-stats',r => r.fulfill({json:report}))
        await click('刷新计数')
        await card.getByText(/正在记录/).waitFor()
        await card.getByRole('button',{name:/00:00，未采样/}).click()
        await card.getByText('00:00 · 未采样').waitFor()
        await click('下一页')
        await card.getByText('连续七天未命中',{exact:true}).waitFor()
        await click('上一页')
        await layout('逐条规则命中与今日趋势')
        await click('近七天')
        await card.getByRole('button',{name:/端口转发/}).click()
        assert.equal(await card.getByRole('group',{name:'端口转发趋势'}).getByRole('button').count(),7)
        for(const colorScheme of ['light','dark']){
          await page.emulateMedia({colorScheme})
          await page.waitForSelector('html[data-theme='+colorScheme+']')
          await layout('规则七天趋势和长端口组 '+colorScheme)
          if(process.env.FERRITE_UI_PREVIEW){
            const width=colorScheme==='light'?1280:375
            await page.setViewportSize({width,height:930})
            await card.screenshot({path:join(process.env.FERRITE_UI_PREVIEW,'rules-'+width+'.png')})
          }
        }
        const filter=card.getByLabel('筛选生效规则')
        await filter.selectOption('idle')
        await card.getByText('本机开放 · UDP 41002',{exact:true}).waitFor()
        assert.equal(await card.locator('.entry').count(),1)
        await filter.selectOption('dnat')
        await card.getByText('TCP 42000 → 192.0.2.2:42001',{exact:true}).waitFor()
        await layout('端口转发筛选',[320,375,768])
        await page.unroute('**/api/firewall/rule-stats')
        await page.route('**/api/firewall/rule-stats',r=>r.fulfill({status:409,json:{message:'等待变更确认'}}))
        await click('刷新计数')
        await card.getByRole('alert').waitFor()
        assert.equal(await card.locator('.entry').count(),0)
        await page.unroute('**/api/firewall/rule-stats')
        await click('收起统计')
        await setting.uncheck()
        assert(!calls.has('/api/firewall/save') && !calls.has('/api/firewall/apply'))
        console.log('规则统计默认关闭、丢弃与转发趋势、分页筛选及双主题布局通过')
        await page.getByLabel('流量统计出口').selectOption('pppoe-wan')
        assert(!calls.has('/api/firewall/apply'))
        await page.getByRole('button', { name:'添加', exact:true }).nth(0).click()
        await page.getByRole('button', { name:'添加', exact:true }).nth(1).click()
        break
      }
      case 'ddns':
        await click('历史')
        await page.locator('[data-testid^=ddns-history] td').first().waitFor()
        await click('添加')
        break
      case 'bark': {
        await page.getByRole('button', { name:/添加设备/ }).click()
        const cert = page.getByRole('checkbox', { name:/站点证书到期/ })
        assert(!await cert.isChecked())
        await cert.check()
        assert(await cert.isChecked())
        break
      }
      case 'tailscale': await page.locator('#ts-routes').fill('192.0.2.240/30'); break
      case 'https': await page.locator('input[name=tls-mode]').last().check(); break
      case 'account': await click('重新生成恢复码'); break
      case 'logs': {
        const audit = page.locator('[data-testid=audit-table]')
        await audit.waitFor()
        await checkRowTargets(audit.locator('tbody .timestamp'))
        await click('筛选')
        await layout('审计筛选',[320,390,768,1280])
        await click('筛选')
        const first=audit.locator('tbody button').first()
        await first.click()
        await audit.getByText(/来源 IP/).waitFor()
        await layout('审计详情',[320,390,768,1280])
        await first.click()
        break
      }
    }
    if (id==='wan'||id==='logs') await review(id)
    else await layout(id)
  }
  for (const name of ['系统日志','占用上限']) {
    await page.getByRole('tab', { name }).click()
    await layout(name)
  }
  assert(![...calls].some(path => path.startsWith('/api/tls/sites')))
  // 原生模式已验证。仅在此段替换为代理模式响应，浏览器仍只连接临时面板。
  {
    const primary = 'router.example.test'
    const longName = 'a'.repeat(61) + '.media.example.test'
    const list = { primary, port:443, limit:7, alerts:false, revision:null, domains:[longName,'old.example.test'] }
    const fingerprint = Array(32).fill('B0').join(':')
    let writes = 0
    await page.route('**/api/tls/status', route => route.fulfill({json:{proxy_origin:'https://' + primary}}))
    await page.route('**/api/tls/sites', route => {
      if (route.request().method() === 'GET') return route.fulfill({json:list})
      const data = route.request().postDataJSON()
      if (!data.password || data.revision !== list.revision) return route.fulfill({status:409, json:{message:'列表已变化'}})
      list.domains = data.domains
      list.revision = String(++writes)
      return route.fulfill({json:{domains:list.domains, revision:list.revision}})
    })
    await page.route('**/api/tls/sites/check', route => {
      const now = Math.floor(Date.now()/1000)
      const sites = [primary,...list.domains].map((domain,i) => i === 2 ?
        {domain,state:'name_mismatch',expires_at:null,issuer:null,fingerprint:null} :
        {domain,state:i ? 'urgent' : 'valid',expires_at:now+(i?5:90)*86400,issuer:'Ferrite Test CA',fingerprint})
      return route.fulfill({json:{checked_at:now,nginx:'active',sites}})
    })
    await visit('https','HTTPS')
    const sites = page.getByRole('region',{name:'本机站点证书'})
    await sites.getByText('域名不匹配').waitFor()
    await sites.getByText('7 天内到期').waitFor()
    assert.equal(await sites.getByRole('link').getAttribute('href'),'#bark')
    assert.equal(await page.locator('input[name=tls-mode]').count(),0)
    await sites.locator('summary').first().click()
    await sites.getByText(fingerprint).first().waitFor()
    for (const colorScheme of ['light','dark']) {
      await page.emulateMedia({colorScheme})
      await page.waitForSelector('html[data-theme='+colorScheme+']')
      await layout('代理站点证书 '+colorScheme)
      if (process.env.FERRITE_UI_PREVIEW) {
        const width = colorScheme==='light'?1280:375
        await page.setViewportSize({width,height:900})
        await sites.screenshot({path:join(process.env.FERRITE_UI_PREVIEW,'sites-'+width+'.png')})
      }
    }
    const pw = sites.getByLabel('当前管理员密码')
    const save = sites.getByRole('button',{name:'保存列表'})
    const input = sites.getByLabel(/附加域名/)
    await click('编辑检查列表')
    await input.fill('media.example.test')
    assert(await save.isDisabled())
    await layout('修改证书检查列表')
    await pw.fill('ui-fixture')
    await click('取消')
    await click('编辑检查列表')
    assert.equal(await pw.inputValue(),'')
    assert.equal(writes,0)
    await input.fill(Array(8).fill('media.example.test').join('\n'))
    await pw.fill('ui-fixture')
    assert(await save.isDisabled())
    await input.fill('media.example.test')
    await save.click()
    await sites.getByText('media.example.test',{exact:true}).waitFor()
    await click('编辑检查列表')
    await input.fill('')
    await pw.fill('ui-fixture')
    await save.click()
    await sites.getByText('证书有效').waitFor()
    assert.equal(await sites.getByRole('listitem').count(),1)
    assert.equal(writes,2)
    await click('重新检查')
    await sites.getByText('证书有效').waitFor()
    assert(!calls.has('/api/tls/apply') && !calls.has('/api/tls/save') && !calls.has('/api/bark/save'))
    for (const path of ['status','sites','sites/check']) await page.unroute('**/api/tls/'+path)
    console.log('代理模式站点证书、列表复核、双主题与默认关闭提醒通过')
  }
  await visit('network','网络设置')
  await page.locator('.setting[href="#wan"]').click()
  await page.getByRole('heading', {name:'互联网'}).waitFor()
  await page.goBack()
  await page.getByRole('heading', {name:'网络设置'}).waitFor()
  await visit('system', '系统设置')
  await page.locator('a[href="#backups"]').click()
  await page.getByRole('heading', {name:'配置备份与恢复'}).waitFor()
  const cap = origin + '/api/logs/journald'
  const saveCap = async n => {
    const result = await page.request.post(cap + '/save', {data:{max_use_mb:n}})
    assert.equal(result.status(), 200)
  }
  const currentCap = async () => (await (await page.request.get(cap + '/config')).json()).config.max_use_mb
  await saveCap(120)
  await click('立即备份')
  await page.getByRole('button', {name:'下载备份 #1'}).waitFor()
  await layout('备份列表')
  const passphrase = randomBytes(24).toString('hex')
  const admin = () => page.getByLabel('当前管理员密码').fill(currentPassword)
  await click('下载备份 #1')
  await page.getByLabel('备份口令', {exact:true}).fill(passphrase)
  await page.getByLabel('再次输入备份口令').fill(passphrase)
  await admin()
  const downloaded = page.waitForEvent('download')
  await click('加密下载')
  const file = await downloaded
  assert(file.suggestedFilename().endsWith('.ferrite'))
  const blob = readFileSync(await file.path())
  assert(blob.toString('ascii').startsWith('FERRITE1.') && !blob.includes('max_use_mb'))
  await saveCap(260)
  await click('导入文件')
  await page.getByLabel('备份文件').setInputFiles({name:'sample.ferrite',mimeType:'application/octet-stream',buffer:blob})
  await page.getByLabel('备份口令', {exact:true}).fill(passphrase)
  await admin()
  await layout('导入备份', [320, 390])
  await click('导入备份')
  await page.getByText('文件导入 #2', {exact:true}).waitFor()
  assert.equal(await currentCap(),260)
  await page.getByRole('button',{name:'恢复',exact:true}).first().click()
  await click('预览恢复')
  await page.getByText('120 MB', {exact:true}).waitFor()
  await layout('恢复预览', [320, 390, 1280])
  await admin()
  assert(await page.getByRole('button',{name:'确认恢复'}).isDisabled())
  await page.getByRole('checkbox',{name:/确认替换/}).check()
  await click('确认恢复')
  await page.getByText('恢复前快照 #3', {exact:true}).waitFor()
  assert.equal(await currentCap(),120)
  assert(!calls.has('/api/logs/journald/apply'))
  await click('删除备份 #2')
  await admin()
  await click('确认删除')
  await page.getByText('文件导入 #2', {exact:true}).waitFor({state:'detached'})
  assert.equal(await currentCap(),120)
  console.log('本机备份、加密下载与导入、恢复前快照和删除检查通过')
  await visit('system', '系统设置')
  // 本机没有 Linux 网口计数器时也覆盖长接口名、计数、缺失字段及移动端卡片。
  await page.route('**/api/maintenance/status', async route => {
    const response = await route.fetch()
    const status = await response.json()
    status.hardware.ports = [
      {name:'veth01234567890',state:'up',speed_mbps:10000,duplex:'full',mtu:1500,rx_errors:12345678,tx_errors:0,rx_dropped:1234,tx_dropped:12},
      {name:'lan-test',state:'down',speed_mbps:null,duplex:null,mtu:9000,rx_errors:null,tx_errors:null,rx_dropped:0,tx_dropped:0},
    ]
    await route.fulfill({response,json:status})
  })
  const expired = {...leases[0],mac:'02:00:00:00:00:fe',expires_unix:9999}
  await page.route('**/api/lan/leases', r => r.fulfill({json:{leases:[...leases,expired],server_now_unix:10000}}))
  await page.locator('.setting[href="#maintenance"]').click()
  await page.getByText(/当前为模拟环境/).waitFor()
  await page.getByText('veth01234567890').waitFor()
  assert.equal(await page.locator('option[value="'+expired.mac+'"]').count(),0)
  await layout('系统运维')
  await page.setViewportSize({width: 320, height: 780})
  assert.equal(await page.locator('table.adaptive thead').isVisible(),false)
  await page.getByLabel('选择唤醒设备').selectOption(leases[0].mac)
  await click('唤醒设备')
  const confirmMaintenance = async () => {
    await admin()
    assert(await page.getByRole('button',{name:'确认提交'}).isDisabled())
    await page.getByRole('checkbox',{name:/我已核对目标/}).check()
    await click('确认提交')
  }
  await confirmMaintenance()
  await page.getByText(/已模拟唤醒/).waitFor()
  const at = new Date(Date.now() + 1800000)
  const local = new Date(at.getTime() - at.getTimezoneOffset() * 60000)
  await page.getByLabel('首次执行时间').fill('2000-01-01T00:00')
  assert(await page.getByRole('button',{name:'安排重启'}).isDisabled())
  await page.getByLabel('首次执行时间').fill(local.toISOString().slice(0,16))
  await click('安排重启')
  await layout('重启确认', [320,375,768])
  await confirmMaintenance()
  await page.getByText(/已安排下次重启/).waitFor()
  await page.reload()
  await click('取消任务')
  await confirmMaintenance()
  await page.getByText('已取消重启任务。',{exact:true}).waitFor()
  const report = page.waitForEvent('download')
  await click('导出诊断摘要')
  const diagnostics = JSON.parse(readFileSync(await (await report).path(), 'utf8'))
  assert.equal(diagnostics.format,1)
  assert(diagnostics.hardware.ports.every(p => /^port-\d+$/.test(p.name)))
  assert(!diagnostics.hardware.host && !JSON.stringify(diagnostics).includes(leases[0].mac))
  console.log('假执行唤醒、重启任务创建和取消、脱敏诊断下载通过')
  {
    assert(![...calls].some(path => path.startsWith('/api/storage/')))
    await page.setViewportSize({width:320,height:330})
    await click('更多')
    await page.locator('.more a[href="#storage"]').click()
    const storage = page.locator('main.storage')
    await storage.getByText('系统使用',{exact:true}).last().waitFor()
    await checkRowTargets(storage.locator('tbody .bus'))
    assert.equal(await storage.getByRole('meter').getAttribute('aria-valuenow'),'65')
    assert(!calls.has('/api/storage/smart'))
    const smart = storage.getByRole('region',{name:'SMART 健康'})
    await click('读取 SMART')
    await smart.getByText('检测通过',{exact:true}).waitFor()
    await smart.getByText('36 °C',{exact:true}).waitFor()
    assert(!(await storage.innerText()).includes('private-test'))
    for(const colorScheme of ['light','dark']){
      await page.emulateMedia({colorScheme})
      await page.waitForSelector('html[data-theme='+colorScheme+']')
      await layout('磁盘清单与健康 '+colorScheme)
      if(process.env.FERRITE_UI_PREVIEW){
        const width=colorScheme==='light'?1280:375
        await page.setViewportSize({width,height:1300})
        await page.evaluate(()=>window.scrollTo(0,0))
        await storage.screenshot({path:join(process.env.FERRITE_UI_PREVIEW,'disks-'+width+'.png')})
      }
    }
    await page.setViewportSize({width:1280,height:880})
    await storage.getByRole('button',{name:/^sdb/}).click()
    await click('读取 SMART')
    await smart.getByText('需要关注',{exact:true}).waitFor()
    await smart.getByText('待处理扇区',{exact:true}).waitFor()
    await layout('长型号与待处理扇区')
    await page.setViewportSize({width:375,height:780})
    const pickDisk=name=>storage.getByRole('button',{name:name+' 磁盘详情'}).click()
    await pickDisk('sda')
    await click('读取 SMART')
    await smart.getByText('待机中',{exact:true}).waitFor()
    assert.equal(await smart.locator('dl').count(),0)
    await pickDisk('sdc')
    await smart.getByText(/USB 转接盘/).waitFor()
    assert.equal(await smart.getByRole('button').count(),0)
    await pickDisk('nvme0n1')
    await smart.getByText('检测通过',{exact:true}).waitFor()
    await page.route('**/api/storage/smart',r=>r.fulfill({status:409,json:{message:'磁盘已变化'}}))
    await click('重新读取')
    await smart.getByRole('alert').waitFor()
    assert.equal(await smart.locator('dl').count(),0)
    await page.unroute('**/api/storage/smart')
    writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-no-smartctl'),'')
    await click('刷新磁盘')
    await storage.getByText(/未检测到 smartctl/).waitFor()
    assert.equal(await storage.getByRole('button',{name:'读取 SMART'}).count(),0)
    await review('storage')
    writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-disks.json'),'{"blockdevices":[]}')
    await click('刷新磁盘')
    await storage.getByText('未发现可显示的磁盘').waitFor()
    assert.equal(await storage.getByRole('meter').count(),0)
    console.log('磁盘识别、按需 SMART、异常与待机、设备变化、工具缺失和空清单通过')
    assert(!calls.has('/api/nas/status') && ![...scripts].some(k=>k.includes('/Nas-')))
    const lanRoot=join(env.FERRITE_AGENT_ROOT,'etc/systemd/network')
    mkdirSync(lanRoot,{recursive:true})
    const lanPath=join(lanRoot,'21-ferrite-lan-bridge.network')
    const previous=existsSync(lanPath) ? readFileSync(lanPath) : null
    writeFileSync(lanPath,'[Network]\nAddress=192.168.50.1/24\n')
    const drives={blockdevices:[
      {kname:'vda',type:'disk',size:1234567,ro:false,mountpoints:['/']},
      {kname:'sdb',type:'disk',size:1024**4,ro:false,rota:true,tran:'sata','disk-seq':3,
        mountpoints:[null],fstype:'ext4',uuid:'12345678-abcd-1234-abcd-123456789012',serial:'private-lab'},
    ]}
    const fixture=join(env.FERRITE_AGENT_ROOT,'fake-nas.json')
    writeFileSync(fixture,JSON.stringify(drives))
    await storage.getByRole('link',{name:'数据卷与共享'}).click()
    const nas=page.locator('main.nas')
    const volume=nas.getByRole('combobox',{name:'数据卷',exact:true})
    await volume.selectOption({index:1})
    const writable=nas.getByLabel('允许写入数据卷')
    assert(!await writable.isChecked())
    await writable.check()
    await nas.getByLabel('启动时恢复挂载与共享').check()
    await nas.getByRole('combobox',{name:'空闲休眠'}).selectOption({label:'空闲 30 分钟后待机'})
    assert.equal(await nas.getByLabel('文件访问权限').count(),0)
    await layout('挂载与空闲休眠')
    const applyNas=async(save=true)=>{
      if(save){
        await click('保存草稿')
        await nas.getByText(/已保存草稿/).waitFor()
      }
      await click('预览存储变更')
      await nas.getByRole('heading',{name:'存储变更预览'}).waitFor()
      await layout('数据卷变更预览',[320,375,768,1280])
      await click('应用存储变更')
      const dialog=page.getByRole('dialog',{name:'确认存储变更'})
      await dialog.getByLabel('当前管理员密码').fill(currentPassword)
      assert(await dialog.getByRole('button',{name:'确认应用'}).isDisabled())
      await dialog.getByRole('checkbox').check()
      await layout('存储复核',[320,375])
      await click('确认应用')
      await nas.getByText(/秒后自动退回/).waitFor()
    }
    const keepNas=async()=>{
      await click('确认保留')
      await nas.getByText('已保留存储设置。').waitFor()
    }
    assert(!calls.has('/api/nas/apply'))
    await applyNas()
    await click('立即退回')
    await nas.getByText(/已恢复原有设置/).waitFor()
    await applyNas(false)
    await keepNas()
    await nas.getByLabel('文件访问权限').selectOption('read')
    await nas.getByLabel('启用独立备份共享').check()
    await nas.getByLabel('备份声明容量（GiB）').fill('320')
    await nas.getByLabel('已有 Samba 账号').fill('backup')
    await layout('SMB 与 Time Machine 表单')
    await applyNas()
    await keepNas()
    await page.reload()
    await nas.getByText('smb://192.168.50.1/FerriteFiles').waitFor()
    await nas.getByText('smb://192.168.50.1/FerriteBackup').waitFor()
    assert.equal(await nas.getByLabel('备份声明容量（GiB）').inputValue(),'320')
    for(const colorScheme of ['light','dark']){
      await page.emulateMedia({colorScheme})
      await page.waitForSelector('html[data-theme='+colorScheme+']')
      await layout('共享运行状态 '+colorScheme)
      if(process.env.FERRITE_UI_PREVIEW){
        const width=colorScheme==='light'?1280:375
        await page.setViewportSize({width,height:1850})
        await page.evaluate(()=>window.scrollTo(0,0))
        await nas.screenshot({path:join(process.env.FERRITE_UI_PREVIEW,'nas-'+width+'.png')})
      }
    }
    await volume.selectOption({index:0})
    await applyNas()
    await keepNas()
    assert.equal(await nas.locator('.addresses').count(),0)
    writeFileSync(fixture, JSON.stringify({blockdevices:drives.blockdevices.slice(0,1)}))
    await click('刷新状态')
    await nas.getByText(/当前没有符合条件的卷/).waitFor()
    if(previous) writeFileSync(lanPath,previous)
    else rmSync(lanPath)
    console.log('受管挂载、休眠、共享预览、复核、退回、重载与卸载通过')
  }
  {
    assert(![...calls].some(p=>p.startsWith('/api/docker/')) && ![...scripts].some(p=>p.includes('/Apps-')))
    await visit('apps','应用')
    const apps=page.locator('main.apps')
    await apps.getByText(/未连接本机 Docker Engine/).waitFor()
    writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-docker'),'')
    await click('刷新状态')
    await apps.getByText('模拟 26').waitFor()
    // 外部应用只读，长名称不得挤掉状态或误显示管理操作。
    const external='external-'+ 'long-name-'.repeat(8)
    await page.route('**/api/docker/status',async route=>{
      const response=await route.fetch()
      const json=await response.json()
      json.live.containers=[
        {id:'a'.repeat(64),name:external,image:'example/'+ 'a'.repeat(60)+':1',state:'running',managed:false,unhealthy:false},
        {id:'b'.repeat(64),name:'media-index',image:'example/media-index:2',state:'exited',managed:false,unhealthy:false},
      ]
      await route.fulfill({response,json})
    })
    await click('刷新状态')
    await apps.getByText('已停止',{exact:true}).waitFor()
    assert.equal(await apps.getByText('外部只读',{exact:true}).count(),2)
    await checkRowTargets(apps.locator('tbody .repo'))
    assert.equal(await apps.getByRole('button',{name:/ 操作$/}).count(),0)
    await layout('外部容器与长镜像名')
    assert(!calls.has('/api/docker/sample'))
    await page.unroute('**/api/docker/status')
    await click('刷新状态')
    await apps.getByText('暂无可显示的容器').waitFor()
    await click('应用商店')
    await apps.getByLabel('搜索应用').fill('NGINX')
    await layout('应用商店')
    await click('查看安装设置')
    await layout('创建容器')
    const confirm=async apply=>{
      const box=page.getByRole('dialog',{name:'确认应用操作'})
      await box.getByLabel('管理员当前密码').fill(currentPassword)
      const btn=box.getByRole('button',{name:apply?'应用变更':'执行操作'})
      assert(await btn.isDisabled())
      await box.getByRole('checkbox').check()
      await layout('应用复核',[320,430,768])
      await btn.click()
      await box.waitFor({state:'hidden'})
      if(apply){
        await apps.getByText(/秒后自动退回/).waitFor()
        await click('保留变更')
        await apps.getByText('已保留应用设置。').waitFor()
      }
    }
    await click('拉取所需镜像')
    await confirm(false)
    await click('保存并预览')
    await confirm(true)
    await apps.getByText('ferrite-nginx',{exact:true}).waitFor()
    await click('ferrite-nginx 监控与日志')
    await apps.getByText(/stdout · ready/).waitFor()
    await review('apps')
    await click('关闭监控')
    await click('ferrite-nginx 操作')
    await layout('容器操作',[320,390,820,1280])
    await click('编辑')
    await apps.getByLabel('内存上限（MiB）').fill('256')
    await click('保存并预览')
    await confirm(true)
    await click('ferrite-nginx 操作')
    await click('停止')
    await confirm(true)
    await click('网络与卷')
    await click('备份到新卷')
    await apps.getByLabel('新卷名称').fill('archive')
    await click('确认复制范围')
    await confirm(false)
    await apps.getByText('archive',{exact:true}).waitFor()
    await layout('应用数据卷')
    assert(![...scripts].some(p=>p.includes('/docker-compose-')))
    await click('Compose')
    const editor=apps.getByLabel('Compose YAML')
    await page.waitForFunction(()=>document.querySelector('main.apps textarea')?.value.includes('nginx'))
    const valid=await editor.inputValue()
    await editor.fill('services: {web: {image: "nginx:latest", privileged: true}}')
    await click('保存项目并预览')
    await apps.getByText(/请核对受限 Compose/).waitFor()
    await editor.fill(valid.replace('256m','320m'))
    await click('保存项目并预览')
    await confirm(true)
    await click('镜像')
    await layout('应用镜像')
    await click('应用商店')
    await page.emulateMedia({colorScheme:'dark'})
    await layout('应用商店深色')
    await page.emulateMedia({colorScheme:'light'})
    console.log('应用商店、资源监控、停机备份和 Compose 白名单通过')
  }
  await page.setViewportSize({width:320,height:780})
  await click('更多')
  await page.locator('.more a[href="#traffic"]').click()
  await page.getByRole('heading',{name:'流量与连接'}).waitFor()
  await page.getByRole('button',{name:'查看用量 test_device',exact:true}).waitFor()
  await review('traffic')
  await click('本月')
  await page.getByText('本月下载',{exact:true}).waitFor()
  await click('今日')
  await click('近 12 个月')
  assert.equal(await page.locator('.content .bars button:visible').count(),12)
  await page.setViewportSize({width:320,height:780})
  await click('查看用量 test_device')
  await page.getByLabel('设备别名').fill('书房工作电脑')
  await page.getByText('上下线记录',{exact:true}).waitFor()
  await layout('流量详情',[320,375,768])
  await click('保存别名')
  await page.getByText('设备别名已保存。',{exact:true}).waitFor()
  await page.reload()
  await page.getByRole('button',{name:'查看用量 书房工作电脑'}).waitFor()
  await page.getByLabel('搜索流量设备').fill('书房')
  assert.equal(await page.locator('table[aria-label=设备用量排行] tbody tr').count(),1)
  await click('端口拓扑')
  await page.getByText('lan0',{exact:true}).waitFor()
  await layout('桥端口拓扑')
  const points=Array.from({length:120},(_,i)=>({at:Math.floor(Date.now()/1000)-(119-i)*30,
    carrier:i!==80,drops:i===11?150:0,errors:i===99?1:0,interface:'pppoe-wan'}))
  await page.route('**/api/traffic/link',r=>r.fulfill({json:points}))
  let requests=0
  await page.route('**/api/traffic/quality', async route=>{
    if(route.request().method()==='GET')return route.fulfill({json:[]})
    requests++
    const action=route.request().postDataJSON()
    assert(action.acknowledge && action.speed)
    return route.fulfill({json:{at:Math.floor(Date.now()/1000),speed:true,dns_ms:18,has_a:true,has_aaaa:false,
      ipv4:{sent:5,received:4,avg_ms:21},ipv6:null,down_bps:120000000,up_bps:20000000}})
  })
  await click('连接质量')
  await click('检查连接')
  await click('返回')
  assert.equal(requests,0)
  await click('限量测速')
  await layout('测速确认',[320,375,768])
  await click('确认测速')
  await page.getByText('检查记录',{exact:true}).waitFor()
  assert.equal(requests,1)
  assert.equal(await page.locator('.spark span').count(),120)
  await layout('双栈质量与测速')
  await click('设备用量')
  await click('清空用量')
  await admin()
  assert(await page.getByRole('button',{name:'确认清空'}).isDisabled())
  await page.getByLabel('确认删除全部用量').check()
  await layout('清空确认',[320,375])
  await click('确认清空')
  await page.getByText('已清空流量统计，别名和上下线记录已保留。',{exact:true}).waitFor()
  assert(!calls.has('/api/policy/status') && ![...scripts].some(k=>k.includes('/Policy-')))
  await click('设备策略')
  await page.getByText(/模拟环境，仅验证策略流程/).waitFor()
  await page.getByLabel('选择策略设备').selectOption(leases[0].mac)
  await click('添加规则')
  await page.getByLabel('上行整形带宽（Mbps）').fill('50')
  await page.getByLabel('上传上限（Mbps）').fill('5')
  await page.getByLabel('下载上限（Mbps）').fill('20')
  await page.getByLabel('流量配额',{exact:true}).check()
  await page.getByLabel('达到配额后').selectOption('limit')
  await page.getByLabel('超额上限（Mbps）').fill('2')
  await page.getByLabel('定时禁止上网').check()
  await click('周日')
  await layout('设备策略表单')
  await click('保存草稿')
  await page.getByText(/策略草稿已保存/).waitFor()
  assert(!calls.has('/api/policy/apply'))
  const applyPolicy=async()=>{
    await click('预览策略')
    await page.getByRole('heading',{name:'变更预览'}).waitFor()
    await layout('策略预览',[320,390,768,1440])
    await click('应用策略')
    await page.getByRole('dialog',{name:'确认应用策略'}).getByLabel('当前管理员密码').fill(currentPassword)
    assert(await page.getByRole('button',{name:'确认应用',exact:true}).isDisabled())
    await page.getByLabel('已核对目标设备和网络影响').check()
    await layout('策略确认',[320,390])
    await click('确认应用')
    await page.getByText(/秒后自动退回/).waitFor()
  }
  await applyPolicy()
  await click('立即退回')
  await page.getByText(/已恢复原策略，草稿保留/).waitFor()
  await applyPolicy()
  await click('确认保留')
  await page.getByText('已确认保留设备策略。',{exact:true}).waitFor()
  await page.reload()
  await click('设备策略')
  await page.getByText(/生效规则 1 条/).waitFor()
  assert.equal(await page.getByLabel('超额上限（Mbps）').inputValue(),'2')
  await layout('生效策略')
  console.log('设备策略、确认、退回和刷新保留检查通过')
  await visit('devices','设备')
  await page.getByRole('button',{name:'查看 书房工作电脑'}).waitFor()
  console.log('设备统计、别名持久化、桥端口、模拟测速和清空保护通过')
  // Bark 加密只用临时设备和回环面板，测试通知由本地浏览器拦截。
  {
    await visit('bark','Bark 通知')
    const form = page.locator('main')
    const add = form.getByRole('button',{name:/添加设备/})
    await add.click()
    await form.getByLabel('设备名称').fill('测试手机')
    await form.getByLabel('服务器地址').fill('https://127.0.0.1:1')
    await form.getByLabel('设备 Key',{exact:true}).fill('local-device-fixture')
    const toggle = form.getByLabel('加密此设备的通知内容')
    assert(!await toggle.isChecked())
    await toggle.check()
    const key = form.getByLabel('加密密钥',{exact:true})
    const mode = form.getByLabel('加密模式')
    const algo = form.getByLabel('加密算法')
    const save = form.getByRole('button',{name:'保存设置'})
    const test = form.getByRole('button',{name:'发送测试通知'})
    assert.equal(await mode.inputValue(),'GCM')
    assert.equal(await algo.inputValue(),'AES256')
    await form.getByText('noPadding',{exact:true}).waitFor()
    assert(await save.isDisabled() && await test.isDisabled())
    await key.fill('incomplete')
    assert(await save.isDisabled())
    await key.fill('')
    await click('随机生成')
    const first = await key.inputValue()
    assert(/^[A-Za-z0-9_-]{32}$/.test(first))
    assert.equal(await key.getAttribute('type'),'password')
    await click('显示加密密钥')
    assert.equal(await key.getAttribute('type'),'text')
    await click('隐藏加密密钥')
    await mode.selectOption('CBC')
    await form.getByText('pkcs7',{exact:true}).waitFor()
    assert.equal(await key.inputValue(),'')
    await algo.selectOption('AES192')
    await click('随机生成')
    assert.equal((await key.inputValue()).length,24)
    await mode.selectOption('ECB')
    await form.getByText(/ECB 不使用 IV/).waitFor()
    await algo.selectOption('AES128')
    await key.fill('1234567890123456')
    assert(await save.isEnabled())
    await layout('Bark 兼容模式',[320,390,768,1280])
    await algo.selectOption('AES256')
    await mode.selectOption('GCM')
    await click('随机生成')
    const secret = await key.inputValue()
    assert(secret.length===32 && secret!==first)
    // 替换浏览器剪贴板，测试不接触系统剪贴板。
    await page.evaluate(()=>{
      Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async s=>{
        if(s!==document.querySelector('input[aria-label="加密密钥"]').value) throw Error('复制值不符')
      }}})
    })
    await click('复制')
    await form.getByText(/已复制到剪贴板/).waitFor()
    await review('bark')
    if(process.env.FERRITE_LAYOUT_PREVIEW) {
      for(const width of [390,1440]){
        await page.setViewportSize({width,height:width===390?844:960})
        await form.locator('fieldset.encryption').evaluate(el=>el.scrollIntoView({block:'center'}))
        await form.locator('fieldset.encryption').screenshot({path:join(process.env.FERRITE_LAYOUT_PREVIEW,'bark-fields-'+width+'.png')})
      }
    }
    assert(!await page.evaluate(s=>[localStorage,sessionStorage].some(store=>JSON.stringify(store).includes(s)),secret))
    await save.click()
    await form.getByText(/已保存，自动通知已关闭/).waitFor()
    assert.equal(await key.inputValue(),'')
    assert(await test.isEnabled())
    assert(await form.getByRole('button',{name:'复制',exact:true}).isDisabled())
    const config = await (await page.request.get(origin+'/api/bark/config')).json()
    assert(!JSON.stringify(config).includes(secret)&&!JSON.stringify(config).includes('local-device-fixture'))
    assert.deepEqual(config.devices[0].encryption,{algorithm:'AES256',mode:'GCM',encryption_key:''})
    await page.reload()
    await key.waitFor()
    assert.equal(await key.inputValue(),'')
    assert(await toggle.isChecked())
    await page.route('**/api/bark/test',r=>{
      const body=r.request().postDataJSON()
      assert.equal(body.name,'测试手机')
      assert.equal(body.revision,config.revision)
      assert.equal(Object.keys(body).length,2)
      return r.fulfill({json:1})
    })
    await test.click()
    await form.getByText(/已提交加密测试通知/).waitFor()
    await form.getByLabel('设备 Key',{exact:true}).fill('replacement')
    assert(await save.isDisabled())
    await form.getByLabel('设备 Key',{exact:true}).fill('')
    await form.getByLabel('在通知中包含完整').check()
    await save.click()
    await form.getByText(/已保存，自动通知已关闭/).waitFor()
    await add.click()
    assert.equal(await toggle.count(),2)
    assert(!await toggle.last().isChecked())
    await form.getByRole('button',{name:'移除'}).last().click()
    await toggle.uncheck()
    page.once('dialog',d=>d.dismiss())
    await save.click()
    assert(await save.isEnabled())
    page.once('dialog',d=>d.accept())
    await save.click()
    await form.getByText(/已保存，自动通知已关闭/).waitFor()
    const off=await (await page.request.get(origin+'/api/bark/config')).json()
    assert(!off.devices[0].encryption)
    console.log('Bark 加密生成、校验、留空保留、回显保护、按设备管理、测试和确认关闭通过')
  }
  {
    await visit('account','管理员用户名')
    const card=page.getByRole('region',{name:'管理员用户名'})
    const submit=card.getByRole('button',{name:'保存并退出登录'})
    const input=card.getByLabel('新用户名',{exact:true})
    const passwordField=card.getByLabel('当前管理员密码')
    await click('修改用户名')
    await input.fill('bad name')
    assert(await submit.isDisabled())
    const renamed='operator_'+'a'.repeat(23)
    await input.fill(renamed)
    assert(await submit.isDisabled())
    await passwordField.fill('deliberately-wrong')
    await submit.click()
    await card.getByRole('alert').waitFor()
    assert.equal(await passwordField.inputValue(),'')
    await review('username')
    await card.getByRole('button',{name:'取消'}).click()
    await click('修改用户名')
    assert.equal(await input.inputValue(),'')
    for (const name of [renamed,'admin']) {
      await input.fill(name)
      await passwordField.fill(currentPassword)
      await submit.click()
      await page.getByText('用户名已修改，请使用新用户名重新登录。',{exact:true}).waitFor()
      assert.equal(await page.getByLabel('用户名',{exact:true}).inputValue(),name)
      assert.equal((await page.request.get(origin+'/api/auth/me')).status(),401)
      if(name===renamed){
        await page.reload()
        assert.equal(await page.getByLabel('用户名',{exact:true}).inputValue(),'')
        await page.getByLabel('用户名',{exact:true}).fill(name)
      }
      await page.getByLabel('密码',{exact:true}).fill(currentPassword)
      await click('登录')
      await card.getByText(name,{exact:true}).waitFor()
      if(name===renamed){
        await visit('access','账号与权限')
        await page.locator('.access h2').filter({hasText:name}).waitFor()
        await layout('改名后管理员显示')
        await click('用户菜单')
        await page.locator('.popover').getByText(name,{exact:true}).waitFor()
        await click('用户菜单')
        await visit('account','管理员用户名')
        await click('修改用户名')
      }
    }
    console.log('管理员改名、密码复核、取消、退出、重新登录和恢复默认名通过')
  }
  {
    const rt={
      exit:'pppoe-wan',route_read:true,config_error:{wan:false,lan:false},
      wan:{mode:'pppoe',address:true,default_matches:true,modem:'static',modem_address:true},
      lan:{address:true,members_match:true,members:3,dhcp:true},
      services:{'ferrite-pppoe':'active','ferrite-dnsmasq':'active',nginx:'active',smbd:'active',docker:'active'},
      queue:{kind:'cake',bps:40000000},policy:{cake_mbps:0,active:false,rules:0},
      traffic:{wan:'pppoe-wan',fresh:true},notifications:{enabled:true,devices:1},
    }
    const base={agent_available:true,agent_busy:false,has_saved:true,has_applied:true,compared_with:'disk',unapplied_changes:false}
    let fail=false
    await page.route('**/api/maintenance/router',r=>r.fulfill(fail?{status:503,json:{}}:{json:rt}))
    const family={family:'v6',addr:'2001:db8::1',addr_note:'已使用委派前缀',last:{result:'unchanged'},failures:0,stopped:false}
    const vpn={installed:true,running:true,backend:'Running',online:true}
    const listeners={udp:['adguard_home'],tcp:['adguard_home']}
    let managed=false
    await page.route('**/api/ddns/status',r=>r.fulfill({json:{entries:[{enabled:true,families:[family]}]}}))
    await page.route('**/api/tailscale/summary',r=>r.fulfill({json:vpn}))
    await page.route('**/api/tls/status',r=>r.fulfill({json:{proxy_origin:'https://gateway.example.test'}}))
    for (const key of ['wan','lan','dns','firewall']) {
      await page.route('**/api/'+key+'/status',r=>r.fulfill({json:{...base,active:key==='firewall'||(key==='dns'&&managed),unapplied_changes:key==='firewall'}}))
    }
    await page.route('**/api/dns/listeners',r=>r.fulfill({json:{
      ...listeners,adguard_origin:fail?'https://user@example.test':'https://dns.example.test',
    }}))
    await visit('network','网络设置')
    const actions=[]
    page.on('request',r=>{if(r.method()!=='GET'||new URL(r.url()).origin!==origin)actions.push(r.method())})
    await page.locator('.setting[href="#router"]').click()
    const panel=page.locator('main.router')
    await panel.getByRole('status').filter({hasText:/更新/}).waitFor()
    await panel.getByText('网桥匹配',{exact:true}).waitFor()
    await panel.getByText('出口匹配',{exact:true}).waitFor()
    await panel.getByText(/CAKE · 40 Mbps/).waitFor()
    await panel.locator('a[href="#firewall"]').getByText('配置有差异').waitFor()
    const link=panel.getByRole('link',{name:'打开 AdGuard Home'})
    assert.equal(await link.getAttribute('href'),'https://dns.example.test')
    const row=key=>panel.locator('a.row[href="#'+key+'"]')
    const refresh=async()=>{
      await click('刷新状态')
      await panel.getByRole('status').filter({hasText:/更新/}).waitFor()
    }
    const flagged=async()=>Promise.all(['ddns','https','tailscale','dns'].map(key=>row(key).locator('.attention').count()))
    assert.deepEqual(await flagged(),[0,0,0,0])
    await row('ddns').getByText('最近成功').waitFor()
    await review('router')
    family.addr=null
    family.addr_note='无可用前缀'
    vpn.backend='NeedsLogin'
    rt.services.nginx='failed'
    listeners.udp.push('dnsmasq')
    await refresh()
    assert.deepEqual(await flagged(),[1,1,1,1])
    await row('ddns').getByText(/未取得 IPv6/).waitFor()
    assert.equal(await link.count(),1)
    vpn.backend='NeedsMachineAuth'
    rt.services.nginx='active'
    family.addr_note=null
    family.last=null
    managed=true
    listeners.tcp=['dnsmasq']
    await refresh()
    assert.deepEqual(await flagged(),[0,0,1,1])
    await row('ddns').getByText(/等待检查结果/).waitFor()
    vpn.backend='Running'
    listeners.udp=['dnsmasq']
    family.addr='2001:db8::2'
    family.last={result:'updated'}
    await refresh()
    assert.deepEqual(await flagged(),[0,0,0,0])
    managed=false
    listeners.udp=listeners.tcp=['adguard_home']
    fail=true
    await refresh()
    assert.equal(await link.count(),0)
    assert.equal(await panel.getByText('网桥匹配',{exact:true}).count(),0)
    assert(await panel.getByText('暂不可用',{exact:true}).count()>0)
    assert.deepEqual(actions,[])
    console.log('路由状态、独立后台、配置差异和局部失败检查通过')
  }
  assert.deepEqual(faults, [])
  console.log('十类导航、主题记忆、动态加载和窄屏表单检查通过')
}

const port = await freePort()
const root = mkdtempSync(join(tmpdir(), 'ferrite-ui-'))
const env = {
  PATH:process.env.PATH, HOME:root, FERRITE_AGENT_FAKE:'1', FERRITE_AGENT_ROOT:join(root,'agent'),
  FERRITE_AGENT_SOCKET:join(root,'test.sock'), FERRITE_DATA_DIR:join(root,'data'),
  FERRITE_LISTEN:'127.0.0.1:'+port, FERRITE_INITIAL_PASSWORD_FILE:join(root,'initial'),
}
const children = []
let browser
try {
  mkdirSync(env.FERRITE_AGENT_ROOT)
  const block = (kname,tran,n,model) => ({
    kname,tran,'disk-seq':n,model,type:'disk',size:512*1024**3,ro:false,rm:false,rota:tran!=='nvme',mountpoints:[],
  })
  const system = block('nvme0n1','nvme',1,'NVMe SSD 512 GB')
  system.children=[
    {kname:'nvme0n1p1',type:'part',ro:false,rm:false,size:512*1024**2,fstype:'vfat',mountpoints:['/boot/efi']},
    {kname:'nvme0n1p2',type:'part',ro:false,rm:false,size:510*1024**3,fstype:'ext4',mountpoints:['/'],
      fssize:500*1024**3,fsused:325*1024**3,fsavail:160*1024**3},
  ]
  const dataDrive = {...block('sdb','sata',3,'Archive-'+ 'A'.repeat(77)),size:4*1024**4,mountpoints:['/mnt/private-test'],fstype:'xfs'}
  writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-disks.json'),JSON.stringify({blockdevices:[
    {...block('sda','sata',2,'Backup HDD'),size:2*1024**4},system,dataDrive,{...block('sdc','usb',4,'USB Disk'),rm:true},
  ]}))
  for(const [name,body] of Object.entries({
    nvme0n1:{nvme_smart_health_information_log:{critical_warning:0,media_errors:0,percentage_used:7,available_spare:100,temperature:36}},
    sda:{smartctl:{exit_status:3}},
    sdb:{ata_smart_attributes:{table:[{id:197,name:'Current_Pending_Sector',raw:{value:2}}]}},
  }))writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-smart-'+name+'.json'),JSON.stringify({
    smartctl:{exit_status:0},smart_status:{passed:true},power_on_time:{hours:2380},power_cycle_count:38,serial_number:'private-test',...body,
  }))
  const leaseDir = join(env.FERRITE_AGENT_ROOT, 'var/lib/misc')
  mkdirSync(leaseDir, {recursive:true})
  writeFileSync(join(leaseDir,'ferrite-dnsmasq.leases'), '0 02:0a:10:31:18:00 192.0.2.15 test_device *\n')
  for(const proto of ['udp','tcp']){
    writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-dns-'+proto),'LISTEN 0 0 192.0.2.1:53 *:* users:(("AdGuardHome",pid=77,fd=4))')
  }
  writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-traffic.json'),JSON.stringify({
    wan:'pppoe-wan',generation:1,truncated:false,
    neighbors:[{mac:leases[0].mac,ip:'192.0.2.15',reachable:true,port:'lan0'},
      {mac:leases[0].mac,ip:'2001:db8:1:2:3:4:5:6',reachable:true,port:'lan0'},
      {mac:leases[1].mac,ip:'2001:db8:1234:5678:abcd:ffff:aaaa:1111',reachable:false,port:'lan1'}],
    counters:[{ip:'192.0.2.15',up:1024,down:4096}]
  }))
  writeFileSync(join(env.FERRITE_AGENT_ROOT,'fake-tailscale.json'), JSON.stringify(fake))
  for (const name of ['ferrite-agent','ferrite-panel']) {
    const file = '../target/debug/' + name
    assert(existsSync(file), '请先构建 panel 和 agent')
    const child = spawn(file, [], { env, stdio:'ignore' })
    children.push(child)
    await once(child, 'spawn')
  }
  for (let i=0; i<150 && !existsSync(env.FERRITE_INITIAL_PASSWORD_FILE); i++) await delay(100)
  assert(children.every(child=>child.exitCode===null) && existsSync(env.FERRITE_INITIAL_PASSWORD_FILE), '临时面板启动失败')
  browser = await webkit.launch({ executablePath:process.env.WEBKIT_EXECUTABLE_PATH || undefined })
  const page = await browser.newPage({ viewport:{width:1440,height:920}, colorScheme:'light' })
  await verify(page, 'http://127.0.0.1:'+port, readFileSync(env.FERRITE_INITIAL_PASSWORD_FILE,'utf8').trim())
} finally {
  await browser?.close()
  await Promise.all(children.map(async child => {
    if (child.exitCode !== null || child.signalCode || !child.pid) return
    const closed = once(child,'exit')
    child.kill()
    const timeout = setTimeout(() => child.kill('SIGKILL'), 5000)
    await closed
    clearTimeout(timeout)
  }))
  rmSync(root, { recursive:true, force:true })
}
