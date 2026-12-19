#!/usr/sbin/nft -f

flush ruleset

define MGMT_IF      = "vmbr0"
define SOC_IF       = "vmbr1"
define MGMT_NET     = 192.168.1.0/24
define SOC_NET      = 10.10.10.0/24
define STAGING_IP   = 10.10.10.254

table inet lab_filter {
    set public_doh_resolvers {
        type ipv4_addr
        flags interval
        elements = {
            1.1.1.1, 1.0.0.1,
            8.8.8.8, 8.8.4.4,
            9.9.9.9, 149.112.112.112,
            208.67.222.222, 208.67.220.220
        }
    }

    chain input {
        type filter hook input priority filter; policy drop;

        iif "lo" accept
        ct state established,related accept
        ct state invalid drop

        # Diagnostic ICMP / ICMPv6 (PMTU discovery & neighbor discovery)
        ip protocol icmp icmp type { echo-reply, destination-unreachable, time-exceeded } limit rate 10/second accept
        ip6 nexthdr icmpv6 icmpv6 type {
            nd-neighbor-solicit, nd-neighbor-advert,
            nd-router-advert, packet-too-big, time-exceeded
        } accept

        # Host management (SSH + Proxmox VE UI) from trusted MGMT_NET only
        iifname $MGMT_IF ip saddr $MGMT_NET tcp dport { 22, 8006 } ct state new accept

        # Internal SOC / Wazuh traffic on isolated bridge
        iifname $SOC_IF ip saddr $SOC_NET tcp dport { 22, 1514, 1515, 443, 9200 } ct state new accept

        # Log and reject unexpected inbound probes
        limit rate 5/minute log prefix "NFT_IN_DROP: " counter reject with icmpx type admin-prohibited
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        ct state established,related accept
        ct state invalid drop

        # Allow explicit lab-to-lab forwarding only (no WAN masquerade by default)
        iifname $SOC_IF oifname $SOC_IF ip saddr $SOC_NET ip daddr $SOC_NET accept

        # Block cross-bridge leakage between SOC and management/WAN
        counter drop
    }

    chain output {
        type filter hook output priority filter; policy drop;

        oif "lo" accept
        ct state established,related accept
        ct state invalid drop

        # Explicit DNS / DoT / DoH / QUIC leak kill-switch (checked before any broader rules)
        udp dport 53 counter reject with icmp type admin-prohibited
        tcp dport 53 counter reject with tcp reset
        tcp dport 853 counter reject with tcp reset
        udp dport 853 counter reject with icmp type admin-prohibited
        ip daddr @public_doh_resolvers tcp dport 443 counter reject with tcp reset
        ip daddr @public_doh_resolvers udp dport 443 counter reject with icmp type admin-prohibited

        # Allow replies/sessions to management subnet (e.g., SSH/UI responses)
        oifname $MGMT_IF ip daddr $MGMT_NET tcp sport { 22, 8006 } accept

        # Allow internal SOC subnet communication only
        oifname $SOC_IF ip daddr $SOC_NET tcp dport { 1514, 1515, 443, 9200 } accept

        # Optional: allow outbound fetches ONLY from an isolated staging VM IP (comment out for strict air-gap)
        # ip saddr $STAGING_IP tcp dport { 80, 443 } ct state new accept

        # Log every blocked egress attempt to catch hidden telemetry or DNS leaks
        limit rate 10/minute log prefix "NFT_OUT_LEAK_BLOCK: " counter reject with icmpx type admin-prohibited
    }
}
sudo systemd-run --on-active=120s --unit=nft-rollback /usr/sbin/nft flush ruleset
sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf
dig @1.1.1.1 example.com +time=2
curl -m 3 https://example.com
sudo journalctl -k -g "NFT_OUT_LEAK_BLOCK" -n 20
sudo systemctl stop nft-rollback.timer nft-rollback.service 2>/dev/null || true
sudo systemctl enable --now nftables



<h1><img src="./asset/logo.svg" style="height:30px">  ClayGL</h1>

<img width="100%" src="./screenshot/claygl-logo.jpg" />

[![NPM Version](https://img.shields.io/npm/v/claygl.svg)](https://github.com/pissang/claygl)
[![Circle CI](https://circleci.com/gh/pissang/claygl.svg?style=shield)](https://circleci.com/gh/pissang/claygl)

ClayGL is a WebGL graphic library for building scalable Web3D applications.

It's easy to use, configurable for high-quality graphics. Benefit from the modularity and tree shaking, it can be scaled down to 22k(gzipped) for a basic 3D application.

#### [Download](https://github.com/pissang/claygl/releases)

#### [API](http://docs.claygl.xyz/api)

#### [Examples](http://examples.claygl.xyz)

## Projects

[ECharts GL](https://github.com/ecomfe/echarts-gl)

<a href="https://github.com/ecomfe/echarts-gl" target="_blank">
<img src="./screenshot/echarts-gl.jpg" width="500" />
</a>

[Clay Viewer](https://github.com/pissang/clay-viewer)

<a href="https://github.com/pissang/clay-viewer" target="_blank">
<img src="./screenshot/clay-viewer.jpg" width="500" />
</a>


[DOTA2 Hero Viewer](https://github.com/pissang/dota2hero)

<a href="https://github.com/pissang/dota2hero" target="_blank">
<img src="./screenshot/dota2hero.jpg" width="500" />
</a>

[Paper Cut Art Generator](https://github.com/pissang/papercut-box-art)

<a href="https://github.com/pissang/papercut-box-art" target="_blank">
<img src="https://github.com/pissang/papercut-box-art/blob/master/screenshots/3.jpg" width="500" alt="">
</a>


[Little Big City](https://github.com/pissang/little-big-city)

<a href="https://github.com/pissang/little-big-city" target="_blank">
<img src="https://github.com/pissang/little-big-city/blob/gh-pages/asset/screenshot.png" width="500" alt="">
</a>


## Quick Start

##### Create a rotating cube

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <script src="lib/claygl.js"></script>
</head>
<body>
  <canvas id="main"></canvas>
  <script>
    clay.application.create('#main', {

      width: window.innerWidth,
      height: window.innerHeight,

      init(app) {
        // Create camera
        this._camera = app.createCamera([0, 2, 5], [0, 0, 0]);

        // Create a RED cube
        this._cube = app.createCube({
            color: '#f00'
        });

        // Create light
        this._mainLight = app.createDirectionalLight([-1, -1, -1]);
      },
      loop(app) {
        this._cube.rotation.rotateY(app.frameTime / 1000);
      }
    });
  </script>
</body>
</html>
```

#### Minimum bundle example

This example is about 22k(gzipped) after bundled by webpack 4.0. It draws a triangle on the screen.

```js
import { Renderer, GeometryBase, Shader, Material } from 'claygl';

const vsCode = `
attribute vec3 position: POSITION;
void main() {
    gl_Position = vec4(position, 1.0);
}
`;
const fsCode = `
void main() {
    gl_FragColor = vec4(0.0, 0.0, 1.0, 1.0);
}
`;

const renderer = new Renderer({
    canvas: document.getElementById('main')
});
renderer.resize(400, 400);

const geometry = new GeometryBase();
geometry.createAttribute('position', 'float', 3);
// Add triangle vertices to position attribute.
geometry.attributes.position.fromArray([
    [-0.5, -0.5, 0],
    [0.5, -0.5, 0],
    [0, 0.5, 0]
]);

const material = new Material({
    shader: new Shader(vsCode, fsCode)
});
renderer.renderPass([ { geometry, material } ]);
```


<!--
## Current Features

+ Scene graph based management of lights, meshes, cameras, materials and shaders
+ Basic primitive geometry procedural generate
  + Cube, sphere, cylinder, cone, plane
+ Phong and lambert buildin shaders which support normal map and environment map
+ Point, directional, spot light
+ Orthographic, perspective camera
+ Graph based post processing
+ High quality shadow
  + PCF or VSM soft shadow
  + PSSM for sun light in large scene
  + Omni light shadow support
+ High performance geometry processing
+ GPU based skinning
  + Support 1D and 2D animation blending with blend tree
+ First person camera control, orbit camera control
+ Skybox, skydom
+ Particle System
+ Support both ray picking and GPU Picking
+ Loader
  + glTF loader
+ Timeline based animation, support spline interpolation between keyframes.
+ Full deferred pipeline.
+ Physically based rendering, Full HDR pipeline.
+ Stereo rendering, VR ready.
 -->

### FBX to glTF2.0 Converter

[Get it](https://github.com/pissang/claygl/blob/master/tools/fbx2gltf.py)

Needs [python3.3](https://www.python.org/download/releases/3.3.0/) and [FBX SDK 2018.1.1](http://usa.autodesk.com/adsk/servlet/pc/item?siteID=123112&id=26416130).

```
usage: fbx2gltf.py [-h] [-e EXCLUDE] [-t TIMERANGE] [-o OUTPUT]
          [-f FRAMERATE] [-p POSE] [-q] [-b]
          file

FBX to glTF converter

positional arguments:
  file

optional arguments:
  -h, --help            show this help message and exit
  -e EXCLUDE, --exclude EXCLUDE
            Data excluded. Can be: scene,animation
  -t TIMERANGE, --timerange TIMERANGE
            Export animation time, in format
            'startSecond,endSecond'
  -o OUTPUT, --output OUTPUT
            Ouput glTF file path
  -f FRAMERATE, --framerate FRAMERATE
            Animation frame per second
  -p POSE, --pose POSE  Start pose time
  -q, --quantize        Quantize accessors with WEB3D_quantized_attributes
            extension
  -b, --binary          Export glTF-binary
  --beautify            Beautify json output.
  --noflipv             If not flip v in texcoord.
```

Input:

+ FBX
+ COLLADA
+ OBJ

Output:

+ Scene hierarchy
+ Mesh and camera
+ PBR material
+ Texture
+ Skin
+ Animation


