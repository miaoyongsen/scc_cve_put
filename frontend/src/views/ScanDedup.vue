<template>
  <n-card title="漏扫去重">
    <n-space vertical :size="18">
      <n-space align="center">
        <n-date-picker v-model:formatted-value="filters.month" value-format="yyyy-MM" type="month" placeholder="选择漏扫月份" :disabled="busy" />
        <n-radio-group v-model:value="filters.scan_type" :disabled="busy">
          <n-radio-button value="内网">内网</n-radio-button><n-radio-button value="外网">外网</n-radio-button>
        </n-radio-group>
        <n-input v-model:value="filters.severity" clearable placeholder="全部等级" :disabled="busy" style="width:160px"/>
        <n-button type="primary" :loading="busy" :disabled="!filters.month" @click="preview">预览去重结果</n-button>
      </n-space>
      <n-space>
        <n-checkbox v-model:checked="filters.history" :disabled="busy">与历史记录去重</n-checkbox>
        <n-checkbox v-model:checked="filters.merge" :disabled="busy">同产品保留最高修复版本</n-checkbox>
      </n-space>
      <n-alert type="info" :show-icon="false">
        只匹配所选月份之前的同类历史库。域名和 IP 分开匹配，端口必须一致。历史按 CVE 匹配，无编号时按漏洞名称匹配。
        同产品仅在安装版本相同且修复版本分支一致时合并，无法判断的单独保留。原始漏扫记录不变。
      </n-alert>
      <template v-if="result">
        <n-space justify="space-between" align="center">
          <n-text strong>原始 {{ count }} 条，最终保留 {{ groups['保留'].length }} 条</n-text>
          <n-space>
            <n-button :disabled="busy||!count" @click="download">导出整改清单及去重明细</n-button>
            <n-button type="primary" :disabled="busy||!groups['保留'].length||saved" @click="confirm">
              {{ saved?'已加入历史记录':'确认已下发，加入历史记录' }}
            </n-button>
          </n-space>
        </n-space>
        <n-radio-group :value="tab" :disabled="busy" @update:value="v=>{tab=v;page=1}">
          <n-radio-button v-for="(items,name) in groups" :key="name" :value="name">{{ name }}（{{ items.length }}）</n-radio-button>
        </n-radio-group>
        <ScanTable :key="tab" :rows="groups[tab].slice((page-1)*size,page*size)" :page="page" :size="size"
          :total="groups[tab].length" :busy="busy" @change="(p,s)=>{page=p;size=s}" />
      </template>
    </n-space>
  </n-card>
</template>
<script setup>
import { ref,reactive,computed,watch } from 'vue'
import { NCard,NSpace,NText,NRadioGroup,NRadioButton,NDatePicker,NButton,NInput,NAlert,NCheckbox,useMessage } from 'naive-ui'
import { previewScans,downloadScans,confirmScans } from '../api'
import ScanTable from './ScanTable.vue'
const filters=reactive({month:null,scan_type:'外网',severity:'High',history:true,merge:true})
const message=useMessage(),busy=ref(false),saved=ref(false),result=ref(null)
const tab=ref('保留'),page=ref(1),size=ref(500)
const groups=computed(()=>result.value?.groups||{})
const count=computed(()=>Object.values(groups.value).reduce((n,rows)=>n+rows.length,0))
watch(filters,()=>{result.value=null})
async function run(action) {
  busy.value=true
  try { await action({...filters,revision:result.value?.revision||''}) }
  catch(e) {
    let body=e.response?.data
    if(body instanceof Blob) {
      try { body=JSON.parse(await body.text()) } catch { body=null }
    }
    if(e.response?.status===409) result.value=null
    message.error(typeof body?.detail==='string'?body.detail:'操作失败，请检查筛选条件并重试')
  } finally {busy.value=false}
}
function preview() {
  result.value=null
  run(async data=>{
    result.value=await previewScans(data)
    saved.value=false
    page.value=1
    tab.value='保留'
  })
}
function confirm() {
  if(!window.confirm('确认已下发 '+filters.month+' '+filters.scan_type+' 全部 '+groups.value['保留'].length+' 条保留记录？加入历史后，后续月份将排除对应漏洞。此操作不会发送消息。')) return
  run(async data=>{
    const res=await confirmScans(data)
    saved.value=true
    message.success('已加入 '+res.count+' 条，跳过重复 '+res.skipped+' 条')
  })
}
function download() {
  run(async data=>{
    const blob=await downloadScans(data)
    const a=document.createElement('a')
    a.href=URL.createObjectURL(blob)
    a.download=filters.month+'_'+filters.scan_type+'_漏扫整改清单.xlsx'
    a.click()
    setTimeout(()=>URL.revokeObjectURL(a.href),30000)
  })
}
</script>
