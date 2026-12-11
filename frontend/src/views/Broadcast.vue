<template>
  <div class="broadcast-page">
    <!-- 帮助说明 -->
    <var-popup v-model:show="showTip" position="top">
      <div class="tip-content">
        <div class="tip-header">
          <svg-icon type="mdi" :path="mdiInformationOutline" width="20" height="20" color="var(--color-primary)" />
          <span class="tip-title">{{ $t('broadcast.tipTitle') }}</span>
        </div>
        <p>{{ $t('broadcast.tipContent') }}</p>
        <ul>
          <li>{{ $t('broadcast.tipItem1') }}</li>
          <li>{{ $t('broadcast.tipItem2') }}</li>
          <li>{{ $t('broadcast.tipItem3') }}</li>
          <li>{{ $t('broadcast.tipItem4') }}</li>
          <li>{{ $t('broadcast.tipItem5') }}</li>
          <li>{{ $t('broadcast.tipItem6') }}</li>
        </ul>
        <p class="tip-notice">{{ $t('broadcast.tipNotice') }}</p>
      </div>
    </var-popup>

    <!-- 运行状态 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiBroadcast" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.title') }}</span>
        <var-button type="primary" size="mini" round text @click="showTip = true">
          <svg-icon type="mdi" :path="mdiHelpCircleOutline" width="14" height="14" color="currentColor" />
        </var-button>
        <div class="block-header-actions">
          <var-chip size="mini" plain :type="running ? 'success' : 'default'">
            <span class="status-dot" :style="{ background: running ? 'var(--color-success)' : 'var(--color-text-disabled)' }" />
            {{ running ? $t('broadcast.running') : $t('broadcast.stopped') }}
          </var-chip>
        </div>
      </div>
      <var-divider />

      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.enable') }}</span>
          <small>{{ $t('broadcast.enableHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.enabled" @change="onEnabledChange" />
      </div>
      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.autostart') }}</span>
          <small>{{ $t('broadcast.autostartHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.autostart" />
      </div>

      <div class="action-row">
        <var-button type="primary" size="small" :loading="busy" @click="doStart" :disabled="!cfg.enabled">
          <svg-icon type="mdi" :path="mdiPlay" width="20" height="20" color="currentColor" />{{ $t('broadcast.start') }}
        </var-button>
        <var-button size="small" :loading="busy" @click="doStop" :disabled="!running">
          <svg-icon type="mdi" :path="mdiStop" width="20" height="20" color="currentColor" />{{ $t('broadcast.stop') }}
        </var-button>
        <var-button size="small" :loading="busy" @click="saveConfig">
          <svg-icon type="mdi" :path="mdiContentSaveOutline" width="20" height="20" color="currentColor" />{{ $t('broadcast.save') }}
        </var-button>
      </div>
      <div v-if="status.last_error" class="error-hint">{{ status.last_error }}</div>
    </var-paper>

    <!-- 基本参数 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiCogOutline" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.basic') }}</span>
      </div>
      <var-divider />

      <div class="form-row">
        <label class="form-label">{{ $t('broadcast.role') }}</label>
        <var-select v-model="cfg.role" :placeholder="$t('broadcast.role')" variant="outlined" size="small">
          <var-option v-for="r in roles" :key="r.key" :label="$t(r.desc_key)" :value="r.key" />
        </var-select>
        <div class="form-hint">{{ $t('broadcast.roleHint') }}</div>
      </div>

      <div class="form-grid">
        <div class="form-row">
          <label class="form-label">{{ $t('broadcast.tunnelPort') }}</label>
          <var-input v-model.number="cfg.tunnel_port" type="number" variant="outlined" size="small" />
          <div class="form-hint">{{ $t('broadcast.tunnelPortHint') }}</div>
        </div>
        <div class="form-row">
          <label class="form-label">{{ $t('broadcast.broadcastAddr') }}</label>
          <var-input v-model="cfg.broadcast_addr" variant="outlined" size="small" placeholder="255.255.255.255" />
          <div class="form-hint">{{ $t('broadcast.broadcastAddrHint') }}</div>
        </div>
      </div>

      <div class="form-row">
        <label class="form-label">{{ $t('broadcast.secret') }}</label>
        <var-input v-model="cfg.secret" variant="outlined" size="small" :placeholder="$t('broadcast.secretPlaceholder')" />
        <div class="form-hint">{{ $t('broadcast.secretHint') }}</div>
      </div>

      <div class="form-row" v-if="interfaceList.length">
        <label class="form-label">{{ $t('broadcast.interfaces') }}</label>
        <var-select v-model="cfg.interfaces" multiple :placeholder="$t('broadcast.interfacesHint')" variant="outlined" size="small">
          <var-option v-for="it in interfaceList" :key="it.ip" :label="`${it.name} (${it.ip})`" :value="it.ip" />
        </var-select>
      </div>

      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.spoofSource') }}</span>
          <small>{{ $t('broadcast.spoofSourceHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.spoof_source" />
      </div>
    </var-paper>

    <!-- 捕获范围：任意 UDP 广播 / 组播 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiAccessPointNetwork" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.captureScope') }}</span>
        <div class="block-header-actions">
          <var-chip size="mini" plain type="primary">{{ $t('broadcast.capture_' + cfg.capture_mode) }}</var-chip>
        </div>
      </div>
      <var-divider />

      <div class="form-row">
        <label class="form-label">{{ $t('broadcast.captureMode') }}</label>
        <var-select v-model="cfg.capture_mode" :placeholder="$t('broadcast.captureMode')" variant="outlined" size="small">
          <var-option v-for="m in captureModes" :key="m.key" :label="$t(m.desc_key)" :value="m.key" />
        </var-select>
        <div class="form-hint">{{ captureModeHint(cfg.capture_mode) }}</div>
        <div v-if="cfg.capture_mode === 'raw' && !rawCapable" class="error-hint">{{ $t('broadcast.rawNeedAdmin') }}</div>
      </div>

      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.autoListenPorts') }}</span>
          <small>{{ $t('broadcast.autoListenPortsHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.auto_listen_ports" />
      </div>
      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.includeEphemeral') }}</span>
          <small>{{ $t('broadcast.includeEphemeralHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.include_ephemeral_ports" />
      </div>
      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.autoGroups') }}</span>
          <small>{{ $t('broadcast.autoGroupsHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.auto_groups" />
      </div>
      <div class="switch-row">
        <div class="switch-label">
          <span>{{ $t('broadcast.autoBroadcast') }}</span>
          <small>{{ $t('broadcast.autoBroadcastHint') }}</small>
        </div>
        <var-switch variant :size="20" v-model="cfg.auto_broadcast" />
      </div>

      <div class="form-grid">
        <div class="form-row">
          <label class="form-label">{{ $t('broadcast.rateLimit') }}</label>
          <var-input v-model.number="cfg.rate_limit" type="number" variant="outlined" size="small" />
          <div class="form-hint">{{ $t('broadcast.rateLimitHint') }}</div>
        </div>
        <div class="form-row">
          <label class="form-label">{{ $t('broadcast.multicastGroups') }}</label>
          <div class="chip-list compact">
            <var-chip v-for="g in cfg.multicast_groups" :key="g" size="small" closable @close="removeGroup(g)" class="item-chip">{{ g }}</var-chip>
            <span v-if="!cfg.multicast_groups.length" class="empty-hint">{{ $t('broadcast.noMulticastGroups') }}</span>
          </div>
          <div class="inline-form">
            <var-input v-model="newGroup" variant="outlined" size="small" :placeholder="$t('broadcast.groupPlaceholder')" @keyup.enter="addGroup" />
            <var-button type="primary" size="small" @click="addGroup"><svg-icon type="mdi" :path="mdiPlus" width="20" height="20" color="currentColor" />{{ $t('broadcast.add') }}</var-button>
          </div>
          <div class="form-hint">{{ $t('broadcast.multicastGroupsHint') }}</div>
        </div>
      </div>

      <div class="form-row">
        <label class="form-label">{{ $t('broadcast.excludePorts') }}</label>
        <div class="chip-list compact">
          <var-chip v-for="p in cfg.exclude_ports" :key="p" size="small" closable @close="removeExclude(p)" class="item-chip">UDP {{ p }}</var-chip>
          <span v-if="!cfg.exclude_ports.length" class="empty-hint">{{ $t('broadcast.noExcludePorts') }}</span>
        </div>
        <div class="inline-form">
          <var-input v-model="newExclude" type="number" variant="outlined" size="small" :placeholder="$t('broadcast.portPlaceholder')" @keyup.enter="addExclude" />
          <var-button type="primary" size="small" @click="addExclude"><svg-icon type="mdi" :path="mdiPlus" width="20" height="20" color="currentColor" />{{ $t('broadcast.add') }}</var-button>
        </div>
        <div class="form-hint">{{ $t('broadcast.excludePortsHint') }}</div>
      </div>
    </var-paper>

    <!-- 对端节点 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiLanConnect" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.peers') }}</span>
        <div class="block-header-actions">
          <var-button type="primary" size="mini" :loading="suggesting" @click="suggestPeers">
            <svg-icon type="mdi" :path="mdiMagnify" width="20" height="20" color="currentColor" />{{ $t('broadcast.suggestPeers') }}
          </var-button>
        </div>
      </div>
      <var-divider />
      <div class="form-hint peers-hint">{{ $t('broadcast.peersHint') }}</div>
      <div class="chip-list">
        <var-chip v-for="p in cfg.peers" :key="p" size="small" closable @close="removePeer(p)" class="item-chip">
          {{ p }}
          <svg-icon v-if="isPeerOnline(p)" type="mdi" :path="mdiCheckCircleOutline" width="12" height="12" />
        </var-chip>
        <span v-if="!cfg.peers.length" class="empty-hint">{{ $t('broadcast.noPeers') }}</span>
      </div>
      <div class="inline-form">
        <var-input v-model="newPeer" variant="outlined" size="small" :placeholder="$t('broadcast.peerPlaceholder')" @keyup.enter="addPeer" />
        <var-button type="primary" size="small" @click="addPeer"><svg-icon type="mdi" :path="mdiPlus" width="20" height="20" color="currentColor" />{{ $t('broadcast.add') }}</var-button>
      </div>
    </var-paper>

    <!-- 协议预设 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiCctv" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.presets') }}</span>
      </div>
      <var-divider />
      <div class="form-hint presets-hint">{{ $t('broadcast.presetsHint') }}</div>
      <div v-for="cat in presetCategories" :key="cat.key" class="preset-group">
        <div class="preset-group-title">{{ $t('broadcast.cat_' + cat.key) }}</div>
        <div class="preset-list">
          <div v-for="p in presetsByCategory(cat.key)" :key="p.key" class="preset-item">
            <var-checkbox :model-value="cfg.presets.includes(p.key)" @change="togglePreset(p.key)">
              <span class="preset-name">{{ p.name }}</span>
            </var-checkbox>
            <div class="preset-meta">
              <var-chip v-for="port in p.ports" :key="port" size="mini" plain type="primary">UDP {{ port }}</var-chip>
              <var-chip v-for="g in p.groups" :key="g" size="mini" plain>{{ g }}</var-chip>
              <span class="preset-desc">{{ p.desc }}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="form-row custom-ports">
        <label class="form-label">{{ $t('broadcast.customPorts') }}</label>
        <div class="chip-list">
          <var-chip v-for="p in cfg.custom_ports" :key="p" size="small" closable @close="removePort(p)" class="item-chip">UDP {{ p }}</var-chip>
          <span v-if="!cfg.custom_ports.length" class="empty-hint">{{ $t('broadcast.noCustomPorts') }}</span>
        </div>
        <div class="inline-form">
          <var-input v-model="newPort" type="number" variant="outlined" size="small" :placeholder="$t('broadcast.portPlaceholder')" @keyup.enter="addPort" />
          <var-button type="primary" size="small" @click="addPort"><svg-icon type="mdi" :path="mdiPlus" width="20" height="20" color="currentColor" />{{ $t('broadcast.add') }}</var-button>
        </div>
      </div>
    </var-paper>

    <!-- 统计与在线状态 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiChartBoxOutline" width="24" height="24" color="var(--color-primary)" />
        <span class="block-title">{{ $t('broadcast.stats') }}</span>
        <div class="block-header-actions">
          <var-button size="mini" text @click="refreshStatus"><svg-icon type="mdi" :path="mdiRefresh" width="20" height="20" color="currentColor" /></var-button>
        </div>
      </div>
      <var-divider />
      <div class="stat-grid">
        <div class="stat-item" v-for="s in statItems" :key="s.key">
          <span class="stat-value">{{ (status.stats || {})[s.key] || 0 }}</span>
          <span class="stat-label">{{ $t(s.label) }}</span>
        </div>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.modeLabel') }}: {{ $t('broadcast.capture_' + (status.capture_mode || 'auto')) }}</span>
        <span>{{ $t('broadcast.autoPorts') }}: {{ (status.auto_ports || []).length }}</span>
        <span v-if="status.raw_active">{{ $t('broadcast.rawActive') }}</span>
        <span v-if="status.raw_error" class="error-hint">{{ status.raw_error }}</span>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.listenPorts') }}:</span>
        <var-chip v-for="p in (status.listen_ports || []).slice(0, 18)" :key="p" size="mini" plain type="primary">{{ p }}</var-chip>
        <span v-if="(status.listen_ports || []).length > 18" class="empty-hint">+{{ (status.listen_ports || []).length - 18 }}</span>
        <span v-if="!(status.listen_ports || []).length" class="empty-hint">-</span>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.peersOnline') }}:</span>
        <var-chip v-for="ip in Object.keys(status.peers_online || {})" :key="ip" size="mini" plain type="success">{{ ip }}</var-chip>
        <span v-if="!Object.keys(status.peers_online || {}).length" class="empty-hint">-</span>
      </div>
      <div class="meta-row">
        <span>{{ $t('broadcast.startedAt') }}: {{ status.started_at || '-' }}</span>
        <span>{{ $t('broadcast.pid') }}: {{ status.pid || '-' }}</span>
      </div>
    </var-paper>

    <!-- 发现的设备 -->
    <var-paper class="bc-block" :elevation="0">
      <div class="block-header">
        <svg-icon type="mdi" :path="mdiWebcam" width="24" height="24" color="var(--color-primary)" />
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
          <span>{{ $t('broadcast.deviceProtocol') }}</span>
          <span>{{ $t('broadcast.deviceTime') }}</span>
        </div>
        <div class="device-row" v-for="(d, i) in status.devices" :key="i">
          <span class="mono">{{ d.ip }}</span>
          <span class="mono">{{ d.port }}</span>
          <span>{{ presetName(d.preset) }}</span>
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
          <var-button size="mini" text @click="loadLogs"><svg-icon type="mdi" :path="mdiRefresh" width="20" height="20" color="currentColor" /></var-button>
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
  mdiBroadcast, mdiCogOutline, mdiLanConnect, mdiCctv, mdiChartBoxOutline,
  mdiWebcam, mdiFileDocumentOutline, mdiHelpCircleOutline, mdiInformationOutline,
  mdiRefresh, mdiMagnify, mdiPlus, mdiPlay, mdiStop, mdiContentSaveOutline,
  mdiCheckCircleOutline, mdiAccessPointNetwork,
} from '@mdi/js'

const { t } = useI18n()

const cfg = reactive({
  enabled: false,
  autostart: false,
  role: 'auto',
  capture_mode: 'auto',
  auto_listen_ports: true,
  include_ephemeral_ports: false,
  auto_groups: true,
  auto_broadcast: true,
  tunnel_port: 15999,
  secret: '',
  peers: [],
  broadcast_addr: '255.255.255.255',
  multicast_groups: [],
  presets: ['all'],
  custom_ports: [],
  exclude_ports: [],
  rate_limit: 500,
  interfaces: [],
  spoof_source: false,
  log_level: 'info',
})
const presetList = ref([])
const presetCategories = ref([])
const captureModes = ref([
  { key: 'auto', desc_key: 'broadcast.capture_auto' },
  { key: 'presets', desc_key: 'broadcast.capture_presets' },
  { key: 'raw', desc_key: 'broadcast.capture_raw' },
])
const rawCapable = ref(true)
const interfaceList = ref([])
const roles = ref([
  { key: 'auto', desc_key: 'broadcast.role_auto' },
  { key: 'device', desc_key: 'broadcast.role_device' },
  { key: 'client', desc_key: 'broadcast.role_client' },
])
const status = ref({})
const logLines = ref([])
const showTip = ref(false)
const busy = ref(false)
const suggesting = ref(false)
const newPeer = ref('')
const newPort = ref('')
const newGroup = ref('')
const newExclude = ref('')

const statItems = [
  { key: 'captured', label: 'broadcast.statCaptured' },
  { key: 'forwarded', label: 'broadcast.statForwarded' },
  { key: 'received', label: 'broadcast.statReceived' },
  { key: 'replayed', label: 'broadcast.statReplayed' },
  { key: 'responses_sent', label: 'broadcast.statResponseSent' },
  { key: 'responses_replayed', label: 'broadcast.statResponseReplayed' },
  { key: 'errors', label: 'broadcast.statErrors' },
  { key: 'dropped', label: 'broadcast.statDropped' },
  { key: 'rate_limited', label: 'broadcast.statRateLimited' },
  { key: 'fragments', label: 'broadcast.statFragments' },
]

const running = computed(() => !!status.value.running)

function presetName(key) {
  const p = presetList.value.find(x => x.key === key)
  if (p) return p.name
  if (key === 'remote') return t('broadcast.remoteDevice')
  if (key === 'raw') return t('broadcast.rawCapture')
  if (key === 'all') return t('broadcast.allBroadcast')
  return key || '-'
}

function presetsByCategory(cat) {
  return presetList.value.filter(p => p.category === cat)
}

function captureModeHint(mode) {
  return t('broadcast.capture_' + mode + '_hint')
}

function isPeerOnline(ip) {
  return Object.prototype.hasOwnProperty.call(status.value.peers_online || {}, ip)
}

function togglePreset(key) {
  cfg.presets = cfg.presets.includes(key)
    ? cfg.presets.filter(x => x !== key)
    : [...cfg.presets, key]
}

async function onEnabledChange() {
  // 开关立即落盘，关闭时同步停止中继；开启由用户点「启动」或自启完成
  await saveConfig(true)
  if (!cfg.enabled && running.value) await doStop()
}

function addPeer() {
  const v = (newPeer.value || '').trim()
  if (!v) return
  if (!cfg.peers.includes(v)) cfg.peers.push(v)
  newPeer.value = ''
}

function removePeer(v) {
  cfg.peers = cfg.peers.filter(x => x !== v)
}

function addPort() {
  const v = parseInt(newPort.value, 10)
  if (!v || v < 1 || v > 65535) {
    toast.error(t('broadcast.invalidPort'))
    return
  }
  if (!cfg.custom_ports.includes(v)) cfg.custom_ports.push(v)
  newPort.value = ''
}

function removePort(v) {
  cfg.custom_ports = cfg.custom_ports.filter(x => x !== v)
}

function addGroup() {
  const v = (newGroup.value || '').trim()
  const parts = v.split('.').map(Number)
  if (parts.length !== 4 || parts.some(x => !Number.isInteger(x) || x < 0 || x > 255)
      || parts[0] < 224 || parts[0] > 239) {
    toast.error(t('broadcast.invalidMulticast'))
    return
  }
  if (!cfg.multicast_groups.includes(v)) cfg.multicast_groups.push(v)
  newGroup.value = ''
}

function removeGroup(v) {
  cfg.multicast_groups = cfg.multicast_groups.filter(x => x !== v)
}

function addExclude() {
  const v = parseInt(newExclude.value, 10)
  if (!v || v < 1 || v > 65535) {
    toast.error(t('broadcast.invalidPort'))
    return
  }
  if (!cfg.exclude_ports.includes(v)) cfg.exclude_ports.push(v)
  newExclude.value = ''
}

function removeExclude(v) {
  cfg.exclude_ports = cfg.exclude_ports.filter(x => x !== v)
}

async function suggestPeers() {
  suggesting.value = true
  try {
    const { data } = await api.broadcast.suggestPeers()
    const list = data?.peers || []
    if (!list.length) {
      toast.info(t('broadcast.noSuggestedPeers'))
      return
    }
    list.forEach(p => { if (!cfg.peers.includes(p.ip)) cfg.peers.push(p.ip) })
    toast.success(t('broadcast.suggestDone', { n: list.length }))
  } catch (e) {
    console.error('获取对端节点失败:', e)
  } finally {
    suggesting.value = false
  }
}

function payload() {
  return {
    enabled: cfg.enabled,
    autostart: cfg.autostart,
    role: cfg.role,
    capture_mode: cfg.capture_mode || 'auto',
    auto_listen_ports: !!cfg.auto_listen_ports,
    include_ephemeral_ports: !!cfg.include_ephemeral_ports,
    auto_groups: !!cfg.auto_groups,
    auto_broadcast: !!cfg.auto_broadcast,
    tunnel_port: Number(cfg.tunnel_port) || 15999,
    secret: cfg.secret || '',
    peers: [...cfg.peers],
    broadcast_addr: cfg.broadcast_addr || '255.255.255.255',
    multicast_groups: [...cfg.multicast_groups],
    presets: [...cfg.presets],
    custom_ports: cfg.custom_ports.map(p => Number(p)),
    exclude_ports: cfg.exclude_ports.map(p => Number(p)),
    rate_limit: Number(cfg.rate_limit) || 0,
    interfaces: [...cfg.interfaces],
    spoof_source: !!cfg.spoof_source,
    log_level: cfg.log_level || 'info',
  }
}

async function saveConfig(silent = false) {
  busy.value = true
  try {
    const { data } = await api.broadcast.saveConfig(payload())
    if (data?.config) applyConfig(data.config)
    await refreshStatus()
    if (!silent) toast.success(t('broadcast.saved'))
    return true
  } catch (e) {
    console.error('保存广播中继配置失败:', e)
    return false
  } finally {
    busy.value = false
  }
}

function applyConfig(c) {
  Object.keys(cfg).forEach(k => {
    if (c[k] !== undefined) cfg[k] = c[k]
  })
  cfg.peers = [...(c.peers || [])]
  cfg.presets = [...(c.presets || [])]
  cfg.custom_ports = [...(c.custom_ports || [])]
  cfg.interfaces = [...(c.interfaces || [])]
  cfg.multicast_groups = [...(c.multicast_groups || [])]
  cfg.exclude_ports = [...(c.exclude_ports || [])]
}

async function doStart() {
  if (!(await saveConfig(true))) return
  busy.value = true
  try {
    await api.broadcast.start()
    await refreshStatus()
    toast.success(t('broadcast.started'))
  } catch (e) {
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
    toast.success(t('broadcast.stoppedToast'))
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
    const [{ data: info }, { data: ps }, { data: ifs }] = await Promise.all([
      api.broadcast.getConfig(),
      api.broadcast.presets(),
      api.broadcast.interfaces(),
    ])
    if (info?.config) applyConfig(info.config)
    if (info?.status) status.value = info.status
    presetList.value = ps?.presets || []
    presetCategories.value = ps?.categories || []
    captureModes.value = ps?.capture_modes || captureModes.value
    rawCapable.value = ps?.raw_capable !== false
    roles.value = ps?.roles || roles.value
    interfaceList.value = ifs?.interfaces || []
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

.form-hint, .form-row .form-hint {
  font-size: 12px;
  color: var(--color-text-secondary);
  line-height: 1.5;
  margin-top: 6px;
}

.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.chip-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  min-height: 28px;
  margin-bottom: 8px;
}

.item-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.inline-form {
  display: flex;
  gap: 8px;
  align-items: center;
}

.inline-form :deep(.var-input) {
  flex: 1;
  min-width: 0;
}

.peers-hint {
  margin-bottom: 10px;
}

.empty-hint {
  font-size: 12px;
  color: var(--color-text-disabled);
}

.presets-hint {
  margin-bottom: 12px;
}

.preset-group {
  margin-bottom: 16px;
}

.preset-group-title {
  font-size: 13px;
  font-weight: 700;
  color: var(--color-primary);
  margin-bottom: 8px;
  padding-left: 4px;
}

.chip-list.compact {
  margin-bottom: 6px;
}

.preset-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.preset-item {
  padding: 10px 12px;
  border-radius: 12px;
  background: var(--color-surface-container-lowest, rgba(127, 127, 127, 0.05));
  border: 1px solid var(--color-outline-variant);
  min-width: 0;
}

.preset-name {
  font-size: 14px;
  font-weight: 600;
}

.preset-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding-left: 30px;
  margin-top: 6px;
}

.preset-desc {
  font-size: 12px;
  color: var(--color-text-secondary);
  flex: 1 1 100%;
  line-height: 1.5;
}

.custom-ports {
  margin-top: 18px;
  margin-bottom: 0;
}

.stat-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 10px;
}

.stat-item {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  padding: 10px 4px;
  border-radius: 12px;
  background: var(--color-surface-container-lowest, rgba(127, 127, 127, 0.05));
  min-width: 0;
}

.stat-value {
  font-family: var(--font-mono);
  font-size: 18px;
  font-weight: 700;
  color: var(--color-primary);
}

.stat-label {
  font-size: 11px;
  color: var(--color-text-secondary);
  text-align: center;
}

.meta-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 12px;
  font-size: 12px;
  color: var(--color-text-secondary);
}

.device-list {
  overflow-x: auto;
  min-width: 0;
}

.device-row {
  display: grid;
  grid-template-columns: 1.2fr 0.7fr 1.3fr 1.4fr;
  gap: 8px;
  padding: 8px 4px;
  font-size: 12px;
  border-bottom: 1px solid var(--color-outline-variant);
  min-width: 420px;
}

.device-head {
  font-weight: 600;
  color: var(--color-text-secondary);
}

.mono {
  font-family: var(--font-mono);
}

.devices-empty {
  padding: 12px 0;
}

.log-box {
  max-height: 260px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--color-text-secondary);
  margin: 0;
}

.tip-content {
  padding: 16px 20px 20px;
  font-size: 13px;
  line-height: 1.7;
}

.tip-header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
}

.tip-title {
  font-size: 15px;
  font-weight: 700;
}

.tip-content ul {
  padding-left: 20px;
  margin: 8px 0;
}

.tip-notice {
  color: var(--color-warning);
  margin-top: 8px;
}

@media (max-width: 767px) {
  .broadcast-page {
    padding: var(--page-gutter);
    padding-bottom: calc(64px + var(--safe-area-inset-bottom, 0px) + 16px);
  }

  .bc-block {
    padding: 12px;
    margin-bottom: 12px;
  }

  .form-grid {
    grid-template-columns: 1fr;
    gap: 0;
  }

  .stat-grid {
    grid-template-columns: repeat(3, 1fr);
  }
}
</style>
