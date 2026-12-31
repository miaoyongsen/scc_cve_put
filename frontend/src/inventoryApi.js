import axios from 'axios'
import {ref} from 'vue'

export const api=axios.create({baseURL:'/api/v1/mde/inventory',timeout:240000})
api.interceptors.request.use(c=>{
  c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'')
  return c
})
export const pendingCount=ref(0)
export async function metadata(){
  const {data}=await api.get('/meta')
  pendingCount.value=data.pending
  return data
}
