<template>
  <div class="page">
    <n-space justify="space-between" align="center">
      <div><h2>漏洞列表</h2><n-text depth="3">黑盒 / 白盒审计漏洞台账，与 CVE 情报监控完全独立。</n-text></div>
      <n-space><n-button @click="load">刷新</n-button><n-button type="primary" @click="startCreate">新增漏洞</n-button></n-space>
    </n-space>
    <n-space style="margin:18px 0" align="center" wrap>
      <n-input v-model:value="search" clearable placeholder="搜索编号、漏洞标题、备注" style="width:270px" @keyup.enter="applyFilters"/>
      <n-select v-model:value="auditType" :options="auditOptions" clearable placeholder="审计类型" style="width:130px" @update:value="applyFilters"/>
      <n-select v-model:value="severity" :options="severityOptions" clearable placeholder="等级" style="width:125px" @update:value="applyFilters"/>
      <n-select v-model:value="status" :options="statusOptions" clearable placeholder="是否修复" style="width:130px" @update:value="applyFilters"/>
      <n-button @click="applyFilters">查询</n-button>
      <n-text depth="3">共 {{total}} 条</n-text>
    </n-space>
    <n-data-table :columns="columns" :data="items" :loading="loading" :row-key="r=>r.id" :pagination="false" :scroll-x="1000" :single-line="false" striped/>
    <n-space justify="end" style="margin-top:16px"><n-pagination :page="page" :page-size="20" :item-count="total" @update:page="changePage"/></n-space>
    <n-modal v-model:show="editVisible" preset="card" :title="editingId?'编辑漏洞':'新增审计漏洞'" style="width:min(650px,95vw)">
      <n-form label-placement="top">
        <n-form-item label="漏洞标题" required><n-input v-model:value="form.title" placeholder="请输入黑盒 / 白盒审计漏洞标题" maxlength="500" show-count/></n-form-item>
        <n-grid :cols="2" :x-gap="16">
          <n-form-item-gi label="审计类型"><n-select v-model:value="form.audit_type" :options="auditOptions"/></n-form-item-gi>
          <n-form-item-gi label="漏洞等级"><n-select v-model:value="form.severity" :options="severityOptions"/></n-form-item-gi>
          <n-form-item-gi span="2" label="是否修复"><n-select v-model:value="form.status" :options="statusOptions"/></n-form-item-gi>
        </n-grid>
        <n-form-item label="备注"><n-input v-model:value="form.remark" type="textarea" :autosize="{minRows:4,maxRows:12}" maxlength="10000" placeholder="可记录漏洞位置、复测说明、修复进度等"/></n-form-item>
      </n-form>
      <n-space justify="end"><n-button @click="editVisible=false">取消</n-button><n-button type="primary" :loading="saving" :disabled="!form.title.trim()" @click="save">保存</n-button></n-space>
    </n-modal>
  </div>
</template>
<script setup>
import {h,ref,onMounted} from 'vue'
import axios from 'axios'
import {NButton,NDataTable,NForm,NFormItem,NFormItemGi,NGrid,NInput,NModal,NPagination,NSelect,NSpace,NTag,NText,useMessage} from 'naive-ui'
const http=axios.create({baseURL:'/api/v1/vulnerability-management'})
http.interceptors.request.use(cfg=>{cfg.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return cfg})
const msg=useMessage()
const items=ref([]),total=ref(0),page=ref(1),loading=ref(false),saving=ref(false)
const search=ref(''),severity=ref(null),status=ref(null),auditType=ref(null)
const editVisible=ref(false),editingId=ref(null)
const blank=()=>({title:'',severity:'高危',audit_type:'黑盒',status:'未修复',remark:''})
const form=ref(blank())
const severityOptions=['严重','高危','中危','低危','未知'].map(v=>({label:v,value:v}))
const statusOptions=['未修复','修复中','已修复','不适用'].map(v=>({label:v,value:v}))
const auditOptions=['黑盒','白盒','其他'].map(v=>({label:v,value:v}))
const columns=[
 {title:'编号',key:'id',width:85,render:r=>'#'+r.id},
 {title:'漏洞标题',key:'title',minWidth:300},
 {title:'等级',key:'severity',width:90,render:r=>h(NTag,{size:'small',type:r.severity==='严重'?'error':r.severity==='高危'?'warning':'default'},()=>r.severity)},
 {title:'审计类型',key:'audit_type',width:110},
 {title:'登记时间',key:'created_at',width:185,render:r=>r.created_at?new Date(r.created_at).toLocaleString('zh-CN'):'—'},
 {title:'是否修复',key:'status',width:110,render:r=>h(NTag,{type:r.status==='已修复'?'success':r.status==='修复中'?'info':'default'},()=>r.status)},
 {title:'备注',key:'remark',minWidth:230,render:r=>h('div',{style:'white-space:pre-wrap;overflow-wrap:anywhere;max-height:85px;overflow:auto'},r.remark||'—')},
 {title:'操作',key:'action',width:120,render:r=>h(NSpace,{size:12},()=>[
   h(NButton,{type:'primary',text:true,onClick:()=>openEdit(r)},()=> '编辑'),
   h(NButton,{type:'error',text:true,onClick:()=>remove(r)},()=> '删除')
 ])}
]
async function load(){
 loading.value=true
 try{const response=await http.get('/findings',{params:{page:page.value,size:20,q:search.value,severity:severity.value||'',status:status.value||'',audit_type:auditType.value||''}});items.value=response.data.data.list;total.value=response.data.data.total}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{loading.value=false}
}
function applyFilters(){page.value=1;load()}
function changePage(p){page.value=p;load()}
function startCreate(){editingId.value=null;form.value=blank();editVisible.value=true}
function openEdit(row){editingId.value=row.id;form.value={title:row.title,severity:row.severity,audit_type:row.audit_type,status:row.status,remark:row.remark||''};editVisible.value=true}
async function save(){
 if(saving.value||!form.value.title.trim())return
 saving.value=true
 try{
   if(editingId.value){await http.put('/findings/'+editingId.value,form.value)}else{await http.post('/findings',form.value)}
   msg.success('保存成功');editVisible.value=false;await load()
 }catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{saving.value=false}
}
async function remove(row){
 if(!confirm('确认删除审计漏洞 #'+row.id+'「'+row.title+'」？此操作不可恢复。'))return
 try{await http.delete('/findings/'+row.id);msg.success('已删除');if(items.value.length===1&&page.value>1)page.value--;await load()}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
}
onMounted(load)
</script>
<style scoped>.page{box-sizing:border-box;margin:20px auto;padding:24px;width:calc(100% - 36px);background:white;border-radius:10px;min-width:0}h2{margin:0 0 6px}</style>
