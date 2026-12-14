const http=require('http'),net=require('net'),crypto=require('crypto');
const PORT=process.env.PORT||8080;
const UUID=(process.env.UUID||'').replace(/-/g,'').toLowerCase();
const uuidBytes=Buffer.from(UUID,'hex');
function vlessLink(host,name){return `vless://${process.env.UUID}@${host}:443?encryption=none&security=tls&type=ws&host=${host}&path=%2Fws#${encodeURIComponent(name)}`;}
const server=http.createServer((req,res)=>{
  const u=new URL(req.url,'http://x');
  if(u.pathname==='/'){res.writeHead(200,{'Content-Type':'text/plain'});return res.end('ok');}
  if(u.pathname==='/sub'){
    let text=process.env.SUB_TEXT||'';
    if(!text){const h=(req.headers.host||'').split(':')[0];text=[vlessLink(h,'美国加利福尼亚机房'),vlessLink(h,'新加坡机房')].join('\n');}
    res.writeHead(200,{'Content-Type':'text/plain'});return res.end(Buffer.from(text).toString('base64'));
  }
  res.writeHead(404);res.end('not found');
});
server.on('upgrade',(req,socket)=>{
  const u=new URL(req.url,'http://x');
  if(u.pathname!=='/ws'||!req.headers['sec-websocket-key'])return socket.destroy();
  const accept=crypto.createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n');
  let buf=Buffer.alloc(0),remote=null,headerDone=false,sendQueue=[];
  function sendFrame(data){const len=data.length;let head;
    if(len<126)head=Buffer.from([0x82,len]);
    else if(len<65536){head=Buffer.alloc(4);head[0]=0x82;head[1]=126;head.writeUInt16BE(len,2);}
    else{head=Buffer.alloc(10);head[0]=0x82;head[1]=127;head.writeBigUInt64BE(BigInt(len),2);}
    socket.write(Buffer.concat([head,data]));}
  function handlePayload(data){
    if(!headerDone){
      if(data.length<18||data[0]!==0||!data.subarray(1,17).equals(uuidBytes))return socket.destroy();
      let off=17;const addonLen=data[off];off+=1+addonLen;
      const cmd=data[off];off+=1;const port=data.readUInt16BE(off);off+=2;
      const atyp=data[off];off+=1;let host;
      if(atyp===1){host=[...data.subarray(off,off+4)].join('.');off+=4;}
      else if(atyp===2){const l=data[off];off+=1;host=data.subarray(off,off+l).toString();off+=l;}
      else if(atyp===3){const parts=[];for(let i=0;i<8;i++)parts.push(data.readUInt16BE(off+i*2).toString(16));host=parts.join(':');off+=16;}
      else return socket.destroy();
      if(cmd!==1)return socket.destroy();
      headerDone=true;sendFrame(Buffer.from([0,0]));
      remote=net.connect(port,host,()=>{for(const q of sendQueue)remote.write(q);sendQueue=[];});
      remote.on('data',sendFrame);remote.on('error',()=>socket.destroy());remote.on('close',()=>socket.destroy());
      const rest=data.subarray(off);if(rest.length)sendQueue.push(rest);
    }else if(remote&&remote.writable)remote.write(data);else sendQueue.push(data);
  }
  socket.on('data',chunk=>{buf=Buffer.concat([buf,chunk]);
    while(buf.length>=2){const fin=buf[0]&0x80,op=buf[0]&0x0f,masked=buf[1]&0x80;let len=buf[1]&0x7f,off=2;
      if(len===126){if(buf.length<4)break;len=buf.readUInt16BE(2);off=4;}
      else if(len===127){if(buf.length<10)break;len=Number(buf.readBigUInt64BE(2));off=10;}
      let mask;if(masked){if(buf.length<off+4)break;mask=buf.subarray(off,off+4);off+=4;}
      if(buf.length<off+len)break;
      let payload=Buffer.from(buf.subarray(off,off+len));buf=buf.subarray(off+len);
      if(masked)for(let i=0;i<payload.length;i++)payload[i]^=mask[i%4];
      if(op===8)return socket.destroy();
      if(op===9){socket.write(Buffer.from([0x8a,0]));continue;}
      if(op===1||op===2||op===0)handlePayload(payload);
    }});
  socket.on('error',()=>{if(remote)remote.destroy();});
});
server.listen(PORT,()=>console.log('listening',PORT));
