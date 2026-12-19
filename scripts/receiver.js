import init, { FrameReceiver } from '/forgesworn_sframe.js'
import { SubtleReceiver } from '/subtle.js'
import { makeFixture } from '/webcrypto.mjs'

let receiver, subtleReceiver, metadata, openWeb
async function handle(data) {
  if (data.args) {
    if (data.backend === 'webcrypto') {
      openWeb = await makeFixture(data.args,data.meta,'decrypt')
    } else if (data.backend === 'hybrid') {
      await init()
      subtleReceiver = data.signed
        ? await SubtleReceiver.signed(...data.args)
        : await SubtleReceiver.create(...data.args)
    } else {
      await init()
      receiver = data.signed ? FrameReceiver.signed(...data.args) : new FrameReceiver(...data.args)
    }
    metadata = data.meta
    self.postMessage('ready')
    return
  }
  const {id, wire} = data
  const start = performance.now()
  const plain = receiver ? receiver.open(wire, metadata)
    : subtleReceiver ? await subtleReceiver.open(wire, metadata)
    : await openWeb(wire)
  const elapsed = performance.now()-start
  if (plain.length !== (id%120 === 0 ? 131072 : 16384)) throw Error('Length mismatch')
  for (let i=0; i<plain.length; ++i) if (plain[i] !== id%251) throw Error('Payload mismatch')
  self.postMessage({id, elapsed})
}
let pending = Promise.resolve()
self.onmessage = ({data}) => {
  pending = pending.then(() => handle(data)).catch(e => self.postMessage({error:String(e)}))
}
