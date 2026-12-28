<template>
  <n-space align="center" justify="space-between" style="margin:16px 0">
    <span>共 {{ total }} 条</span>
    <n-pagination :page="page" :page-size="size" :item-count="total" :disabled="busy"
      show-size-picker show-quick-jumper :page-sizes="[20,50,100,200,500]"
      @update:page="p => emit('change',p,size)" @update:page-size="s => emit('change',1,s)" />
  </n-space>
  <n-data-table :key="page + '-' + size" :columns="columns" :data="rows" :loading="busy"
    :scroll-x="columns.reduce((n,col)=>n+col.width,0)" virtual-scroll :max-height="540" />
</template>
<script setup>
import { scanColumns } from './scanColumns'
import { computed } from 'vue'
import { NDataTable, NPagination, NSpace } from 'naive-ui'
const props = defineProps({rows:Array,total:Number,page:Number,size:Number,busy:Boolean,history:Boolean,headers:Array})
const emit = defineEmits(['change','details'])
const columns = computed(() => {
  if (props.history) return scanColumns(props.headers, row=>emit('details',row))
  const keys = ['编号','原因','产品','修复版本']
  keys.push('Affected Hosts','Port','Severity','CVE','Finding Name','Owner','Region','通知日','Fix','Fix Date','来源编号','Raw Scan Result','Advice')
  return keys.map(key => ({
    title:key, key, width:['Port','编号','Severity'].includes(key) ? 95 :
      ['原因','Finding Name','Raw Scan Result','Advice','Affected Hosts'].includes(key) ? 290 : 165,
    ellipsis:{tooltip:{style:'max-width:min(700px,80vw);max-height:55vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere'}}
  }))
})
</script>
