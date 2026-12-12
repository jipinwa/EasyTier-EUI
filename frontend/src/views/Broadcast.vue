<template>
  <div class="broadcast-page">
    <!-- 说明 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiInformationOutline" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.tipTitle') }}</span>
        <div class="block-header-actions">
          <var-button size="mini" text @click="showTip = !showTip">
            <svg-icon type="mdi" :path="showTip ? mdiChevronUp : mdiChevronDown" width="20" height="20" color="currentColor" />
          </var-button>
        </div>
      </div>
      <template v-if="showTip">
        <var-divider />
        <p class="tip-content">{{ $t('broadcast.tipContent') }}</p>
        <p class="tip-notice">{{ $t('broadcast.tipNotice') }}</p>
      </template>
    </var-paper>

    <!-- 开关与操作 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiBroadcast" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.relay') }}</span>
        <div class="block-header-actions">
          <var-chip size="mini" plain :type="running ? 'success' : 'default'">
            <span class="status-dot" :style="{ background: running ? 'var(--color-success)' : 'var(--color-text-secondary)' }"></span>
            {{ running ? $t('broadcast.runningText') : $t('broadcast.stoppedText') }}
          </var-chip>
        </div>
      </div>
      <var-divider />
      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.enable') }}</span>
          <small>{{ $t('broadcast.enableHint') }}</small>
        </div>
        <var-switch v-model="cfg.enabled" :size="20" @change="onEnabledChange" />
      </div>
      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.autostart') }}</span>
          <small>{{ $t('broadcast.autostartHint') }}</small>
        </div>
        <var-switch v-model="cfg.autostart" :size="20" />
      </div>
      <div class="action-row">
        <var-button type="primary" :loading="busy" :disabled="busy" @click="saveConfig(false)">
          <svg-icon type="mdi" :path="mdiContentSaveOutline" width="18" height="18" color="currentColor" />
          <span class="btn-text">{{ $t('broadcast.save') }}</span>
        </var-button>
        <var-button type="success" :loading="busy" :disabled="busy || running" @click="doStart">
          <svg-icon type="mdi" :path="mdiPlay" width="18" height="18" color="currentColor" />
          <span class="btn-text">{{ $t('broadcast.start') }}</span>
        </var-button>
        <var-button type="danger" :loading="busy" :disabled="busy || !running" @click="doStop">
          <svg-icon type="mdi" :path="mdiStop" width="18" height="18" color="currentColor" />
          <span class="btn-text">{{ $t('broadcast.stop') }}</span>
        </var-button>
      </div>
      <p v-if="errorText" class="error-hint">{{ errorText }}</p>
    </var-paper>

    <!-- 隧道参数 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiLanConnect" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.tunnel') }}</span>
      </div>
      <var-divider />
      <div class="form-row">
        <label class="form-label">{{ $t('broadcast.tunnelPort') }}</label>
        <var-input v-model="cfg.tunnel_port" type="number" variant="outlined" size="small" />
        <div class="form-hint">{{ $t('broadcast.tunnelPortHint') }}</div>
      </div>
      <div class="form-row">
        <label class="form-label">{{ $t('broadcast.secret') }}</label>
        <var-input v-model="cfg.secret" variant="outlined" size="small" :placeholder="defaultSecret" />
        <div class="form-hint">{{ $t('broadcast.secretHint') }}</div>
      </div>
      <p class="form-hint auto-peers">{{ $t('broadcast.autoPeersHint') }}</p>
    </var-paper>

    <!-- 运行状态 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiChartBoxOutline" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.stats') }}</span>
        <div class="block-header-actions">
          <var-button size="mini" text @click="refreshStatus">
            <svg-icon type="mdi" :path="mdiRefresh" width="20" height="20" color="currentColor" />
          </var-button>
        </div>
      </div>
      <var-divider />
      <div class="stat-grid">
        <div class="stat-item" v-for="s in statItems" :key="s.key">
          <span class="stat-value">{{ (status.stats || {})[s.key] || 0 }}</span>
          <span class="stat-label">{{ $t(s.label) }}</span>
        </div>
      </div>
      <div v-if="status.vpn_bind" class="meta-row">
        <span>{{ $t('broadcast.vpnBind') }}: {{ status.vpn_bind }}</span>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.captureLabel') }}:
          {{ status.capture === 'raw' ? $t('broadcast.captureRaw') : $t('broadcast.capturePort') }}
        </span>
        <span>{{ $t('broadcast.portCount') }}: {{ status.port_count || 0 }}</span>
        <span>{{ $t('broadcast.groupCount') }}: {{ (status.multicast_groups || []).length }}</span>
        <span>{{ $t('broadcast.directedCount') }}: {{ (status.directed_broadcasts || []).length }}</span>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.forwardPeers') }}:</span>
        <var-chip v-for="ip in (status.peers || [])" :key="ip" size="mini" plain type="primary">{{ ip }}</var-chip>
        <span v-if="!(status.peers || []).length" class="empty-hint">{{ $t('broadcast.noPeersAuto') }}</span>
      </div>
      <div v-if="running && !(status.peers || []).length" class="peer-warn">
        {{ $t('broadcast.noPeersWarn') }}
      </div>
      <div v-else-if="running && !(status.peers_online || []).length" class="peer-warn">
        {{ $t('broadcast.noOnlinePeers') }}
      </div>
      <!-- Windows 防火墙没放行隧道端口时，本机只发不收（已收到恒为 0、在线对端为空） -->
      <div v-if="fwBlocked" class="fw-warn">
        <span class="fw-text">{{ status.firewall.message }}</span>
        <var-button size="mini" type="warning" :loading="fwBusy" @click="fixFirewall">
          {{ $t('broadcast.fwFix') }}
        </var-button>
      </div>
      <p v-if="fwBlocked && status.firewall.command" class="fw-cmd">
        {{ $t('broadcast.fwCmdHint') }}: {{ status.firewall.command }}
      </p>
      <div class="meta-row">
        <span>{{ $t('broadcast.peersOnline') }}:</span>
        <var-chip v-for="ip in (status.peers_online || [])" :key="ip" size="mini" plain type="success">{{ ip }}</var-chip>
        <span v-if="!(status.peers_online || []).length" class="empty-hint">-</span>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.startedAt') }}: {{ status.started_at || '-' }}</span>
        <span>{{ $t('broadcast.pid') }}: {{ status.pid || '-' }}</span>
      </div>
      <p v-if="status.raw_error" class="form-hint">{{ status.raw_error }}</p>
      <p v-if="status.last_error" class="error-hint">{{ status.last_error }}</p>
    </var-paper>

    <!-- 设备 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiAccessPointNetwork" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.devices') }}</span>
        <div class="block-header-actions">
          <var-chip size="mini" plain type="primary">{{ (status.devices || []).length }}</var-chip>
        </div>
      </div>
      <var-divider />
      <div v-if="!(status.devices || []).length" class="empty-hint devices-empty">{{ $t('broadcast.noDevices') }}</div>
      <div v-else class="device-list">
        <div class="device-row device-head">
          <span>{{ $t('broadcast.deviceIp') }}</span>
          <span>{{ $t('broadcast.devicePort') }}</span>
          <span>{{ $t('broadcast.deviceTime') }}</span>
        </div>
        <div class="device-row" v-for="(d, i) in status.devices" :key="i">
          <span class="mono">{{ d.ip }}</span>
          <span class="mono">{{ d.port }}</span>
          <span class="mono">{{ d.last_seen }}</span>
        </div>
      </div>
    </var-paper>

    <!-- 日志 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiFileDocumentOutline" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.logs') }}</span>
        <div class="block-header-actions">
          <var-button size="mini" text @click="loadLogs">
            <svg-icon type="mdi" :path="mdiRefresh" width="20" height="20" color="currentColor" />
          </var-button>
        </div>
      </div>
      <var-divider />
      <div v-if="!logLines.length" class="empty-hint">{{ $t('broadcast.noLogs') }}</div>
      <pre v-else class="log-box">{{ logLines.join('\n') }}</pre>
    </var-paper>
  </div>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import api from '../utils/api.js'
import toast from '../components/toast.js'
import { createPoller } from '../utils/poller.js'
import SvgIcon from '@jamescoyle/vue-icon'
import {
  mdiBroadcast, mdiLanConnect, mdiChartBoxOutline, mdiAccessPointNetwork,
  mdiFileDocumentOutline, mdiInformationOutline, mdiChevronDown, mdiChevronUp,
  mdiRefresh, mdiPlay, mdiStop, mdiContentSaveOutline,
} from '@mdi/js'

const { t } = useI18n()

// 只有 4 个配置项：开关、自启、隧道端口、共享密钥（对端自动发现）
const cfg = reactive({
  enabled: false,
  autostart: false,
  tunnel_port: 15999,
  secret: '',
})
const status = ref({})
const logLines = ref([])
const showTip = ref(false)
const busy = ref(false)
const defaultSecret = ref('easytier-eui-broadcast')
const errorText = ref('')

const statItems = [
  { key: 'captured', label: 'broadcast.statCaptured' },
  { key: 'forwarded', label: 'broadcast.statForwarded' },
  { key: 'received', label: 'broadcast.statReceived' },
  { key: 'responses', label: 'broadcast.statResponses' },
  { key: 'dropped', label: 'broadcast.statDropped' },
]

const running = computed(() => !!status.value.running)

// Windows 防火墙没放行入站 UDP 时：本机能发不能收 → 在线对端永远为空
const fwBlocked = computed(() => {
  const fw = status.value.firewall
  return !!(fw && fw.supported && !fw.ok)
})
const fwBusy = ref(false)

async function fixFirewall() {
  fwBusy.value = true
  try {
    const { data } = await api.broadcast.fixFirewall()
    if (data?.ok) {
      toast.success(t('broadcast.fwFixed'))
      await refreshStatus()
    } else {
      errorText.value = data?.message || t('broadcast.fwFailed')
      toast.error(errorText.value)
    }
  } catch (e) {
    errorText.value = e?.response?.data?.message || String(e?.message || e)
    toast.error(errorText.value)
  } finally {
    fwBusy.value = false
  }
}

async function onEnabledChange(value) {
  // Varlet 的 switch 先 emit change、后更新 v-model，
  // 这里必须用回调参数回填，否则保存的是旧值（开关会弹回）
  if (typeof value === 'boolean') cfg.enabled = value
  const saved = await saveConfig(true)
  if (!saved) {
    cfg.enabled = !cfg.enabled
    return
  }
  if (cfg.enabled && !running.value) await doStart()
  if (!cfg.enabled && running.value) await doStop()
}

function payload() {
  return {
    enabled: !!cfg.enabled,
    autostart: !!cfg.autostart,
    tunnel_port: Number(cfg.tunnel_port) || 15999,
    secret: cfg.secret || '',
  }
}

async function saveConfig(silent = false) {
  busy.value = true
  errorText.value = ''
  try {
    const { data } = await api.broadcast.saveConfig(payload())
    if (data?.config) applyConfig(data.config)
    await refreshStatus()
    if (!silent) toast.success(t('broadcast.saved'))
    return true
  } catch (e) {
    errorText.value = e?.response?.data?.message || String(e?.message || e)
    console.error('保存广播中继配置失败:', e)
    return false
  } finally {
    busy.value = false
  }
}

function applyConfig(c) {
  cfg.enabled = !!c.enabled
  cfg.autostart = !!c.autostart
  cfg.tunnel_port = c.tunnel_port || 15999
  cfg.secret = c.secret || ''
}

async function doStart() {
  if (!(await saveConfig(true))) return
  busy.value = true
  errorText.value = ''
  try {
    await api.broadcast.start()
    await refreshStatus()
    toast.success(t('broadcast.started'))
  } catch (e) {
    errorText.value = e?.response?.data?.message || String(e?.message || e)
    console.error('启动广播中继失败:', e)
  } finally {
    busy.value = false
  }
}

async function doStop() {
  busy.value = true
  try {
    await api.broadcast.stop()
    await refreshStatus()
    toast.success(t('broadcast.stopped'))
  } catch (e) {
    console.error('停止广播中继失败:', e)
  } finally {
    busy.value = false
  }
}

async function refreshStatus() {
  try {
    const { data } = await api.broadcast.status()
    if (data) status.value = data
  } catch (e) {
    console.error('获取广播中继状态失败:', e)
  }
}

async function loadLogs() {
  try {
    const { data } = await api.broadcast.logs({ lines: 150 })
    logLines.value = data?.lines || []
  } catch (e) {
    console.error('获取广播中继日志失败:', e)
  }
}

const statusPoller = createPoller({ interval: 4000, immediate: false })

onMounted(async () => {
  try {
    const { data: info } = await api.broadcast.getConfig()
    if (info?.config) applyConfig(info.config)
    if (info?.status) status.value = info.status
    if (info?.default_secret) defaultSecret.value = info.default_secret
  } catch (e) {
    console.error('加载广播中继配置失败:', e)
  }
  await Promise.all([refreshStatus(), loadLogs()])
  statusPoller.start(async () => {
    if (document.hidden) return
    await refreshStatus()
  })
})

onBeforeUnmount(() => statusPoller.stop())
</script>

<style scoped>
.broadcast-page {
  padding: var(--page-top-gap) 0 0;
  max-width: 800px;
  margin: 0 auto;
}

.bc-block {
  margin-bottom: var(--section-gap);
  padding: 16px;
  border-radius: 20px;
  background: var(--color-surface-container-low) !important;
  border: none;
  box-shadow: var(--card-shadow);
  min-width: 0;
}

.block-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
  min-width: 0;
}

.block-title {
  font-size: 16px;
  font-weight: 700;
  color: var(--color-on-surface);
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.block-header-actions {
  display: flex;
  align-items: center;
  gap: 4px;
  margin-left: auto;
}

.status-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  margin-right: 5px;
  vertical-align: middle;
}

.switch-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 0;
}

.switch-label {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  font-size: 14px;
  color: var(--color-on-surface);
}

.switch-label small {
  font-size: 12px;
  color: var(--color-text-secondary);
  line-height: 1.4;
}

.action-row {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
}

.btn-text {
  margin-left: 4px;
}

.error-hint {
  margin-top: 10px;
  font-size: 12px;
  color: var(--color-danger);
  word-break: break-all;
}

.form-row {
  margin-bottom: 16px;
  min-width: 0;
}

.form-label {
  display: block;
  font-size: 13px;
  color: var(--color-text-secondary);
  margin-bottom: 8px;
}

.auto-peers {
  margin: 4px 0 0;
}

.form-hint {
  font-size: 12px;
  color: var(--color-text-secondary);
  line-height: 1.5;
  margin-top: 6px;
}

.chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 8px;
}

.item-chip {
  max-width: 100%;
}

.inline-form {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}

.inline-form .var-input {
  flex: 1 1 180px;
  min-width: 140px;
}

.empty-hint {
  font-size: 13px;
  color: var(--color-text-secondary);
}

.peer-warn {
  margin: 2px 0 6px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--color-warning);
}

.fw-warn {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  margin: 2px 0 4px;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--color-warning-container, rgba(255, 152, 0, 0.08));
  font-size: 12px;
  line-height: 1.5;
  color: var(--color-warning);
}

.fw-text {
  flex: 1;
  min-width: 180px;
}

.fw-cmd {
  margin: 0 0 6px;
  font-size: 11px;
  line-height: 1.5;
  color: var(--color-text-secondary);
  word-break: break-all;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.stat-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}

.stat-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 10px 12px;
  border-radius: 14px;
  background: var(--color-surface-container);
}

.stat-value {
  font-size: 18px;
  font-weight: 700;
  color: var(--color-on-surface);
}

.stat-label {
  font-size: 12px;
  color: var(--color-text-secondary);
}

.meta-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  font-size: 13px;
  color: var(--color-text-secondary);
  padding: 4px 0;
}

.devices-empty {
  padding: 8px 0;
}

.device-row {
  display: grid;
  grid-template-columns: 1.2fr 0.8fr 1.4fr;
  gap: 8px;
  padding: 6px 0;
  font-size: 13px;
  color: var(--color-on-surface);
  border-bottom: 1px dashed var(--color-outline-variant);
}

.device-head {
  font-size: 12px;
  color: var(--color-text-secondary);
}

.mono {
  font-family: var(--font-mono, monospace);
  word-break: break-all;
}

.log-box {
  max-height: 260px;
  overflow: auto;
  margin: 0;
  padding: 10px;
  border-radius: 12px;
  background: var(--color-surface-container);
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-all;
}

.tip-content {
  margin: 8px 0;
  font-size: 13px;
  line-height: 1.6;
  color: var(--color-on-surface);
}

.tip-notice {
  margin: 0;
  font-size: 12px;
  line-height: 1.6;
  color: var(--color-text-secondary);
}
</style>
