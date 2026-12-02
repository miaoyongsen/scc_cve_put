<template>
  <div class="asset-page">
    <section class="overview">
      <h2><span class="heading-icon">▤</span> 资产概览 <small>Assets Overview</small></h2>
      <div class="metrics">
        <button v-for="m in summary" :key="m.label" class="metric" :class="{active:filterStatus===m.filter}" @click="chooseFilter(m.filter)">
          <strong>{{m.value}}</strong><span>{{m.label}}</span>
        </button>
      </div>
    </section>
    <section class="detail-card">
      <div class="table-header">
        <div><h2>资产明细 <small>Assets Details</small></h2></div>
        <div class="actions">
          <n-button class="yellow-button" :loading="exporting" @click="exportFile">Export 导出</n-button>
          <n-button @click="downloadTemplate">模板下载</n-button>
          <n-button @click="chooseImport" :loading="importing">批量导入</n-button>
          <n-button @click="reload">刷新</n-button>
          <n-button type="primary" @click="openCreate">新增资产</n-button>
        </div>
        <input ref="importInput" type="file" hidden accept=".xls,.xlsx,.xlsm,.csv,.tsv,.ods" @change="importFile"/>
      </div>
      <div class="filters">
        <n-input v-model:value="query" clearable placeholder="搜索项目、资产名称、DA No、URL" style="width:300px" @keyup.enter="search"/>
        <n-select v-model:value="filterStatus" clearable :options="statusOptions" placeholder="测试状态" style="width:150px" @update:value="search"/>
        <n-button @click="search">查询</n-button>
        <n-text depth="3">共 {{total}} 条资产</n-text>
      </div>
      <n-data-table class="asset-table" :columns="columns" :data="rows" :loading="loading" :row-key="r=>r.id" :single-line="false" :pagination="false" :scroll-x="1820"/>
      <div class="pager"><n-pagination :page="page" :page-size="20" :item-count="total" @update:page="changePage"/></div>
    </section>

    <n-modal v-model:show="editVisible" preset="card" :title="editingId?'编辑资产':'新增资产'" style="width:min(970px,96vw);max-height:92vh;overflow:auto">
      <n-form label-placement="top">
        <n-grid cols="1 s:2 m:3" responsive="screen" :x-gap="15">
          <n-form-item-gi v-for="field in fields" :key="field.key" :label="field.label" :span="field.key==='asset_name'?2:1">
            <n-input v-model:value="form[field.key]" :placeholder="field.key==='asset_name'?'必填':field.label"/>
          </n-form-item-gi>
        </n-grid>
      </n-form>
      <n-space justify="end"><n-button @click="editVisible=false">取消</n-button><n-button type="primary" :loading="saving" :disabled="!form.asset_name.trim()" @click="save">保存</n-button></n-space>
    </n-modal>
    <n-modal v-model:show="resultVisible" preset="card" title="资产批量导入结果" style="width:min(700px,95vw)">
      <n-alert :type="importResult.errors?.length?'warning':'success'">成功导入 {{importResult.imported||0}} 条；校验失败 {{importResult.errors?.length||0}} 条。{{importResult.errors?.length?'本次未写入任何数据':''}}</n-alert>
      <n-data-table v-if="importResult.errors?.length" style="margin-top:14px" :columns="errorColumns" :data="importResult.errors" :pagination="{pageSize:10}"/>
    </n-modal>
  </div>
</template>
<script setup>
import {h,ref,computed,onMounted} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NDataTable,NForm,NFormItemGi,NGrid,NInput,NModal,NPagination,NSelect,NSpace,NText,useMessage} from 'naive-ui'
const http=axios.create({baseURL:'/api/v1/audit-assets'})
http.interceptors.request.use(config=>{config.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return config})
const msg=useMessage()
const fields=[
 {key:'project',label:'Project 项目'}, {key:'asset_name',label:'AssetName 资产名称'}, {key:'entity',label:'Entity 实体'},
 {key:'da_no',label:'DA No'}, {key:'testing_type',label:'Testing Type 测试类型'},
 {key:'application_url',label:'Application URL'}, {key:'network',label:'Network 网络'},
 {key:'application_type',label:'Application Type 应用类型'}, {key:'complexity',label:'Complexity 复杂度'},
 {key:'start_date',label:'Start Date 开始日期'}, {key:'end_date',label:'End Date 结束日期'},
 {key:'test_status',label:'Test Status 测试状态'}, {key:'it_owner',label:'IT Owner'},
 {key:'business_owner',label:'Business Owner'}
]
const empty=()=>Object.fromEntries(fields.map(field=>[field.key,field.key==='test_status'?'Received':'']))
const form=ref(empty()),rows=ref([]),total=ref(0),page=ref(1),query=ref(''),filterStatus=ref(null)
const statusCounts=ref({}),loading=ref(false),saving=ref(false),importing=ref(false),exporting=ref(false)
const editVisible=ref(false),editingId=ref(null),importInput=ref(null),resultVisible=ref(false)
const importResult=ref({imported:0,errors:[]})
const errorColumns=[{title:'行号',key:'row',width:100},{title:'错误原因',key:'reason'}]
const summary=computed(()=>[
 {label:'全部资产',value:Object.values(statusCounts.value).reduce((a,b)=>a+Number(b||0),0),filter:null},
 ...['Received','Start','End'].map(s=>({label:s,value:statusCounts.value[s]||0,filter:s}))
])
const statusOptions=computed(()=>Object.keys(statusCounts.value).map(v=>({label:v,value:v})))
const columns=[
 ...fields.map(field=>({
  title:field.label.split(' ')[0]==='Application'?'Application URL':field.label.split(' ')[0]==='Testing'?'Testing Type':field.label.split(' ')[0]==='Start'?'Start Date':field.label.split(' ')[0]==='End'?'End Date':field.label.split(' ')[0]==='Test'?'Test Status':field.label.split(' ')[0]==='IT'?'IT Owner':field.label.split(' ')[0]==='Business'?'Business Owner':field.label.split(' ')[0],
  key:field.key,minWidth:field.key==='asset_name'?230:field.key==='project'?150:field.key==='application_url'?200:120,
  render:row=>field.key==='application_url'&&/^https?:\/\//.test(row[field.key]||'')?
   h('a',{href:row[field.key],target:'_blank',rel:'noopener noreferrer'},row[field.key]):h('span',{style:'overflow-wrap:anywhere'},row[field.key]||'—')
 })),
 {title:'操作',key:'actions',width:125,fixed:'right',render:r=>h(NSpace,{size:10},()=>[
  h(NButton,{text:true,type:'primary',onClick:()=>openEdit(r)},()=> '编辑'),
  h(NButton,{text:true,type:'error',onClick:()=>remove(r)},()=> '删除')
 ])}
]
async function load(){loading.value=true;try{const r=await http.get('',{params:{page:page.value,size:20,q:query.value,test_status:filterStatus.value||''}});rows.value=r.data.data.list;total.value=r.data.data.total}catch(e){msg.error(e.response?.data?.detail||e.message)}finally{loading.value=false}}
async function loadOverview(){try{statusCounts.value=(await http.get('/overview')).data.data.statuses||{}}catch(e){msg.error('资产统计加载失败')}}
function reload(){load();loadOverview()}
function chooseFilter(s){filterStatus.value=s;search()}
function search(){page.value=1;load()}
function changePage(p){page.value=p;load()}
function openCreate(){editingId.value=null;form.value=empty();editVisible.value=true}
function openEdit(row){editingId.value=row.id;form.value=Object.fromEntries(fields.map(f=>[f.key,row[f.key]||'']));editVisible.value=true}
async function save(){saving.value=true;try{if(editingId.value)await http.put('/item/'+editingId.value,form.value);else await http.post('',form.value);msg.success('保存成功');editVisible.value=false;reload()}catch(e){msg.error(e.response?.data?.detail||e.message)}finally{saving.value=false}}
async function remove(row){if(!confirm('确定删除资产 '+row.asset_name+'？'))return;try{await http.delete('/item/'+row.id);msg.success('已删除');reload()}catch(e){msg.error(e.response?.data?.detail||e.message)}}
function saveBlob(data,name){const url=URL.createObjectURL(data);const a=document.createElement('a');a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1500)}
async function downloadTemplate(){try{const r=await http.get('/template',{responseType:'blob'});saveBlob(r.data,'资产列表导入模板.xlsx')}catch(e){msg.error('模板下载失败')}}
async function exportFile(){exporting.value=true;try{const r=await http.get('/export',{params:{q:query.value,test_status:filterStatus.value||''},responseType:'blob'});saveBlob(r.data,'资产列表.xlsx')}catch(e){msg.error('导出失败')}finally{exporting.value=false}}
function chooseImport(){importInput.value?.click()}
async function importFile(e){const file=e.target.files?.[0];e.target.value='';if(!file)return;if(!/\.(xls|xlsx|xlsm|csv|tsv|ods)$/i.test(file.name)){msg.error('支持xls、xlsx、xlsm、csv、tsv、ods');return}if(file.size>20*1024*1024){msg.error('文件不能超过20MB');return}if(!confirm('确认导入 '+file.name+'？请检查文件中没有重复资产。'))return
 importing.value=true;try{const body=new FormData();body.append('file',file);const r=await http.post('/import',body);importResult.value=r.data.data||{imported:0,errors:[]};resultVisible.value=true;if(r.data.code===0){msg.success('导入成功');page.value=1;reload()}else msg.warning('导入未通过校验')}catch(e){msg.error(e.response?.data?.detail||e.message)}finally{importing.value=false}}
onMounted(reload)
</script>
<style scoped>
.asset-page{background:#f7f7f7;padding:22px 28px 36px;min-height:calc(100vh - 53px);box-sizing:border-box;color:#484848}
.overview,.detail-card{background:white;border:1px solid #e4e4e4;border-radius:12px;padding:22px 24px;margin-bottom:26px}
.overview h2{color:#666;margin:0 0 20px;font-size:25px}.overview h2 small{font-size:13px;font-weight:400;color:#999;margin-left:10px}
.heading-icon{margin-right:8px;color:#444}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(130px,250px));gap:30px}
.metric{border:0;background:#f8f8f8;cursor:pointer;padding:0;color:#666}
.metric strong{font-size:58px;display:block;padding:23px 8px;font-weight:760}
.metric span{background:#e0e0e0;font-size:15px;font-weight:700;display:block;padding:12px}
.metric:hover,.metric.active{box-shadow:inset 0 0 0 2px #cacaca}
.table-header{background:#828282;color:white;border-radius:9px 9px 0 0;padding:13px 18px;display:flex;align-items:center;justify-content:space-between;gap:15px;flex-wrap:wrap}
.table-header h2{font-size:23px;margin:0}.table-header small{font-size:13px;font-weight:400;margin-left:8px}
.actions{display:flex;flex-wrap:wrap;gap:8px}.yellow-button{background:#ffe500!important;border-color:#ffe500!important;color:#252525!important;font-weight:700}
.filters{display:flex;flex-wrap:wrap;align-items:center;gap:9px;background:#fafafa;padding:16px 12px}
.asset-table :deep(.n-data-table-th){background:#e0e0e0!important;font-weight:700!important;color:#333!important}
.asset-table :deep(.n-data-table-td){padding:14px 11px!important;vertical-align:top!important}
.pager{display:flex;justify-content:flex-end;margin-top:18px}
@media(max-width:960px){.asset-page{padding:13px}.overview,.detail-card{padding:14px}.metrics{gap:12px}.metric strong{font-size:39px}}
@media(max-width:540px){.metrics{grid-template-columns:repeat(2,minmax(110px,1fr))}}
</style>