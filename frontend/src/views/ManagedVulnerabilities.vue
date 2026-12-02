<template>
  <div class="page">
    <n-space justify="space-between" align="center">
      <div><h2>漏洞列表</h2><n-text depth="3">按 CVE 聚合展示，修复状态和备注独立保存，不影响漏洞采集及推送。</n-text></div>
      <n-button @click="load">刷新</n-button>
    </n-space>
    <n-space style="margin:18px 0" align="center" wrap>
      <n-input v-model:value="search" clearable placeholder="搜索 CVE、漏洞标题、来源" style="width:260px" @keyup.enter="applyFilters"/>
      <n-select v-model:value="severity" :options="severityOptions" clearable placeholder="等级" style="width:130px" @update:value="applyFilters"/>
      <n-select v-model:value="status" :options="statusOptions" clearable placeholder="是否修复" style="width:130px" @update:value="applyFilters"/>
      <n-button type="primary" @click="applyFilters">查询</n-button>
      <n-text depth="3">共 {{total}} 条</n-text>
    </n-space>
    <div class="table-wrapper">
      <n-data-table :columns="columns" :data="items" :loading="loading" :row-key="r=>r.key" :pagination="false" :scroll-x="1250" :single-line="false" striped/>
    </div>
    <n-space justify="end" style="margin-top:16px">
      <n-pagination :page="page" :page-size="20" :item-count="total" @update:page="changePage"/>
    </n-space>
    <n-modal v-model:show="editVisible" preset="card" title="编辑漏洞处置" style="width:min(620px,95vw)">
      <n-descriptions :column="1" bordered>
        <n-descriptions-item label="编号">{{editing.cve||'内部记录 #'+editing.id}}</n-descriptions-item>
        <n-descriptions-item label="标题">{{editing.title}}</n-descriptions-item>
        <n-descriptions-item label="等级">{{editing.severity}}</n-descriptions-item>
      </n-descriptions>
      <n-form label-placement="top" style="margin-top:18px">
        <n-form-item label="是否修复"><n-select v-model:value="editStatus" :options="statusOptions"/></n-form-item>
        <n-form-item label="备注"><n-input v-model:value="editRemark" type="textarea" :autosize="{minRows:4,maxRows:12}" placeholder="记录处置进度、负责人、修复情况等"/></n-form-item>
      </n-form>
      <n-space justify="end"><n-button @click="editVisible=false">取消</n-button><n-button type="primary" :loading="saving" @click="save">保存</n-button></n-space>
    </n-modal>
  </div>
</template>
<script setup>
import {h,ref,onMounted} from 'vue'
import axios from 'axios'
import {NButton,NDataTable,NDescriptions,NDescriptionsItem,NForm,NFormItem,NInput,NModal,NPagination,NSelect,NSpace,NTag,NText,useMessage} from 'naive-ui'

const http=axios.create({baseURL:'/api/v1/vulnerability-management'})
http.interceptors.request.use(cfg=>{cfg.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return cfg})
const msg=useMessage()
const items=ref([]),total=ref(0),page=ref(1),loading=ref(false),saving=ref(false)
const search=ref(''),severity=ref(null),status=ref(null)
const editVisible=ref(false),editing=ref({}),editStatus=ref('未修复'),editRemark=ref('')
const severityOptions=['严重','高危','中危','低危','未知'].map(v=>({label:v,value:v}))
const statusOptions=['未修复','修复中','已修复','不适用'].map(v=>({label:v,value:v}))
const columns=[
 {title:'编号',key:'cve',width:175,render:r=>r.cve||'#'+r.id},
 {title:'漏洞标题',key:'title',minWidth:300},
 {title:'等级',key:'severity',width:90,render:r=>h(NTag,{size:'small',type:r.severity==='严重'?'error':r.severity==='高危'?'warning':'default'},()=>r.severity)},
 {title:'来源',key:'sources',minWidth:155,render:r=>(r.sources||[]).join('、')||'—'},
 {title:'发现时间',key:'first_seen',width:185,render:r=>r.first_seen?new Date(r.first_seen).toLocaleString('zh-CN'):'—'},
 {title:'是否修复',key:'status',width:120,render:r=>h(NTag,{type:r.status==='已修复'?'success':r.status==='修复中'?'info':'default'},()=>r.status)},
 {title:'备注',key:'remark',minWidth:240,render:r=>h('div',{class:'notes'},r.remark||'—')},
 {title:'操作',key:'action',width:95,fixed:'right',render:r=>h(NButton,{type:'primary',text:true,onClick:()=>openEdit(r)},()=> '编辑')}
]
async function load(){
 loading.value=true
 try{const response=await http.get('/findings',{params:{page:page.value,size:20,q:search.value,severity:severity.value||'',status:status.value||''}});items.value=response.data.data.list;total.value=response.data.data.total}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{loading.value=false}
}
function applyFilters(){page.value=1;load()}
function changePage(p){page.value=p;load()}
function openEdit(row){editing.value=row;editStatus.value=row.status;editRemark.value=row.remark||'';editVisible.value=true}
async function save(){
 if(saving.value)return
 saving.value=true
 try{await http.put('/findings/'+encodeURIComponent(editing.value.key),{status:editStatus.value,remark:editRemark.value});msg.success('保存成功');editVisible.value=false;await load()}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{saving.value=false}
}
onMounted(load)
</script>
<style scoped>
.page{box-sizing:border-box;margin:20px auto;padding:24px;width:calc(100% - 36px);background:white;border-radius:10px;min-width:0}
h2{margin:0 0 6px}.table-wrapper{max-width:100%;overflow:auto}.notes{white-space:pre-wrap;overflow-wrap:anywhere;max-height:90px;overflow:auto}
</style>
