import fs from 'node:fs';
import path from 'node:path';
import hre, { ethers } from 'hardhat';

async function main(): Promise<void> {
  const network = await ethers.provider.getNetwork();
  const chainId = Number(network.chainId);

  if (chainId === 1) {
    throw new Error('Refusing automated deployment to Ethereum Mainnet (chainId 1)');
  }

  const [deployer] = await ethers.getSigners();
  if (!deployer) {
    throw new Error('No deployer signer configured (check REGISTRY_SIGNER_PRIVATE_KEY)');
  }

  console.log(`Deploying ReleaseRegistry on chainId=${chainId} (${hre.network.name}) with account: ${deployer.address}`);

  const Factory = await ethers.getContractFactory('ReleaseRegistry');
  const registry = await Factory.deploy(deployer.address);
  await registry.waitForDeployment();

  const address = await registry.getAddress();
  const txHash = registry.deploymentTransaction()?.hash ?? null;
  console.log('ReleaseRegistry deployed to:', address);

  const deploymentsDir = path.resolve(__dirname, '../deployments');
  fs.mkdirSync(deploymentsDir, { recursive: true });
  const recordPath = path.join(deploymentsDir, `${hre.network.name}.json`);
  fs.writeFileSync(
    recordPath,
    JSON.stringify(
      {
        network: hre.network.name,
        chainId,
        contract: 'ReleaseRegistry',
        address,
        deployer: deployer.address,
        txHash,
        deployedAt: new Date().toISOString(),
      },
      null,
      2,
    ),
    'utf8',
  );
  console.log('Deployment metadata saved to:', recordPath);

  if (hre.network.name !== 'hardhat' && hre.network.name !== 'localhost' && process.env.ETHERSCAN_API_KEY) {
    console.log('Verifying contract on Etherscan...');
    await hre.run('verify:verify', {
      address,
      constructorArguments: [deployer.address],
    });
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
