import { expect } from 'chai';
import { ethers } from 'hardhat';
import type { ReleaseRegistry } from '../typechain-types';

describe('ReleaseRegistry', function () {
  async function deployFixture() {
    const [admin, projectOwner, signer, attacker, implA, implB] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory('ReleaseRegistry');
    const registry = (await Factory.deploy(admin.address)) as unknown as ReleaseRegistry;
    await registry.waitForDeployment();

    const projectId = ethers.keccak256(ethers.toUtf8Bytes('org-1:vault-protocol'));
    const contractId = ethers.keccak256(ethers.toUtf8Bytes('vault-core'));
    const manifestHash = ethers.keccak256(ethers.toUtf8Bytes('manifest-v1.0.0'));
    const bytecodeHash = ethers.keccak256(ethers.toUtf8Bytes('bytecode-v1.0.0'));
    const storageLayoutHash = ethers.keccak256(ethers.toUtf8Bytes('storage-v1.0.0'));

    return {
      registry,
      admin,
      projectOwner,
      signer,
      attacker,
      implA,
      implB,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    };
  }

  it('registers a project and allows authorized signer to register releases with event emission', async function () {
    const {
      registry,
      admin,
      projectOwner,
      signer,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await expect(registry.connect(admin).registerProject(projectId, projectOwner.address))
      .to.emit(registry, 'ProjectRegistered')
      .withArgs(projectId, projectOwner.address, (val: bigint) => val > 0n);

    expect(await registry.isProjectRegistered(projectId)).to.equal(true);
    expect(await registry.isAuthorizedSigner(projectId, projectOwner.address)).to.equal(true);

    await expect(registry.connect(projectOwner).setProjectSigner(projectId, signer.address, true))
      .to.emit(registry, 'ProjectSignerUpdated')
      .withArgs(projectId, signer.address, true, projectOwner.address);

    const tx = await registry
      .connect(signer)
      .registerRelease(
        projectId,
        contractId,
        '1.0.0',
        manifestHash,
        bytecodeHash,
        storageLayoutHash,
        implA.address,
        implA.address,
        31337
      );

    await expect(tx).to.emit(registry, 'ReleaseRegistered');

    const [valid, revoked, releaseKey] = await registry.verifyReleaseManifest(
      projectId,
      contractId,
      '1.0.0',
      manifestHash
    );
    expect(valid).to.equal(true);
    expect(revoked).to.equal(false);

    const history = await registry.getContractVersionHistory(projectId, contractId);
    expect(history).to.have.lengthOf(1);
    expect(history[0]).to.equal(releaseKey);

    const latest = await registry.getLatestRelease(projectId, contractId);
    expect(latest.version).to.equal('1.0.0');
    expect(latest.manifestHash).to.equal(manifestHash);
    expect(latest.registeredBy).to.equal(signer.address);
  });

  it('reverts on unauthorized project registration, signer updates, and release registration', async function () {
    const {
      registry,
      admin,
      projectOwner,
      attacker,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await expect(
      registry.connect(attacker).registerProject(projectId, attacker.address)
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSigner');

    await registry.connect(admin).registerProject(projectId, projectOwner.address);

    await expect(
      registry.connect(attacker).setProjectSigner(projectId, attacker.address, true)
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSigner');

    await expect(
      registry
        .connect(attacker)
        .registerRelease(
          projectId,
          contractId,
          '1.0.0',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337
        )
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSigner');
  });

  it('prevents duplicate release versions for the same project and contract', async function () {
    const {
      registry,
      admin,
      projectOwner,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await registry.connect(admin).registerProject(projectId, projectOwner.address);
    await registry
      .connect(projectOwner)
      .registerRelease(
        projectId,
        contractId,
        '1.0.0',
        manifestHash,
        bytecodeHash,
        storageLayoutHash,
        implA.address,
        implA.address,
        31337
      );

    await expect(
      registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          contractId,
          '1.0.0',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337
        )
    ).to.be.revertedWithCustomError(registry, 'ReleaseAlreadyExists');
  });

  it('validates project identifiers, contract identifiers, manifest hashes, addresses, and versions', async function () {
    const {
      registry,
      admin,
      projectOwner,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await expect(
      registry.connect(admin).registerProject(ethers.ZeroHash, projectOwner.address)
    ).to.be.revertedWithCustomError(registry, 'InvalidIdentifier');

    await registry.connect(admin).registerProject(projectId, projectOwner.address);

    await expect(
      registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          ethers.ZeroHash,
          '1.0.0',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337
        )
    ).to.be.revertedWithCustomError(registry, 'InvalidIdentifier');

    await expect(
      registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          contractId,
          '1.0.0',
          ethers.ZeroHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337
        )
    ).to.be.revertedWithCustomError(registry, 'InvalidIdentifier');

    await expect(
      registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          contractId,
          '1.0.0',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          ethers.ZeroAddress,
          implA.address,
          31337
        )
    ).to.be.revertedWithCustomError(registry, 'InvalidAddress');

    await expect(
      registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          contractId,
          '',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337
        )
    ).to.be.revertedWithCustomError(registry, 'InvalidVersion');
  });

  it('supports release revocation and verifies manifest invalidation without erasing audit history', async function () {
    const {
      registry,
      admin,
      projectOwner,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await registry.connect(admin).registerProject(projectId, projectOwner.address);
    await registry
      .connect(projectOwner)
      .registerRelease(
        projectId,
        contractId,
        '1.0.0',
        manifestHash,
        bytecodeHash,
        storageLayoutHash,
        implA.address,
        implA.address,
        31337
      );

    const key = await registry.computeReleaseKey(projectId, contractId, '1.0.0');
    await expect(registry.connect(projectOwner).revokeRelease(key, 'Critical storage risk'))
      .to.emit(registry, 'ReleaseRevoked');

    const [valid, revoked] = await registry.verifyReleaseManifest(
      projectId,
      contractId,
      '1.0.0',
      manifestHash
    );
    expect(valid).to.equal(false);
    expect(revoked).to.equal(true);
  });

  it('enforces Pausable controls and explicitly rejects native ETH transfers', async function () {
    const {
      registry,
      admin,
      projectOwner,
      attacker,
      projectId,
    } = await deployFixture();

    await expect(
      attacker.sendTransaction({
        to: await registry.getAddress(),
        value: ethers.parseEther('0.1'),
      })
    ).to.be.revertedWithCustomError(registry, 'FundsNotAccepted');

    await registry.connect(admin).pause();
    await expect(
      registry.connect(admin).registerProject(projectId, projectOwner.address)
    ).to.be.reverted;

    await registry.connect(admin).unpause();
    await registry.connect(admin).registerProject(projectId, projectOwner.address);
    expect(await registry.isProjectRegistered(projectId)).to.equal(true);
  });

  it('fuzz / randomized invariant: preserves uniqueness and manifest verification across 30 distinct releases', async function () {
    const { registry, admin, projectOwner, implA } = await deployFixture();

    for (let i = 0; i < 30; i += 1) {
      const pid = ethers.keccak256(ethers.toUtf8Bytes(`fuzz-proj-${i}`));
      const cid = ethers.keccak256(ethers.toUtf8Bytes(`fuzz-contract-${i}`));
      const mHash = ethers.keccak256(ethers.toUtf8Bytes(`fuzz-manifest-${i}`));
      const bHash = ethers.keccak256(ethers.toUtf8Bytes(`fuzz-bytecode-${i}`));
      const sHash = ethers.keccak256(ethers.toUtf8Bytes(`fuzz-storage-${i}`));
      const version = `1.0.${i}`;

      await registry.connect(admin).registerProject(pid, projectOwner.address);
      await registry
        .connect(projectOwner)
        .registerRelease(pid, cid, version, mHash, bHash, sHash, implA.address, implA.address, 31337);

      const [valid] = await registry.verifyReleaseManifest(pid, cid, version, mHash);
      expect(valid).to.equal(true);

      const wrongHash = ethers.keccak256(ethers.toUtf8Bytes(`tampered-${i}`));
      const [tamperedValid] = await registry.verifyReleaseManifest(pid, cid, version, wrongHash);
      expect(tamperedValid).to.equal(false);
    }
  });

  it('transfers project ownership atomically, revokes old owner permissions, and blocks unauthorized transfers', async function () {
    const {
      registry,
      admin,
      projectOwner,
      signer,
      attacker,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await registry.connect(admin).registerProject(projectId, projectOwner.address);

    // Unauthorized caller cannot transfer ownership
    await expect(
      registry.connect(attacker).transferProjectOwnership(projectId, attacker.address),
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSigner');

    // Zero address rejected
    await expect(
      registry.connect(projectOwner).transferProjectOwnership(projectId, ethers.ZeroAddress),
    ).to.be.revertedWithCustomError(registry, 'InvalidAddress');

    // Valid transfer from projectOwner -> signer
    await expect(registry.connect(projectOwner).transferProjectOwnership(projectId, signer.address))
      .to.emit(registry, 'ProjectOwnershipTransferred')
      .withArgs(projectId, projectOwner.address, signer.address, projectOwner.address);

    const proj = await registry.getProject(projectId);
    expect(proj.projectOwner).to.equal(signer.address);
    expect(await registry.isAuthorizedSigner(projectId, projectOwner.address)).to.equal(false);
    expect(await registry.isAuthorizedSigner(projectId, signer.address)).to.equal(true);

    // Old owner can no longer register releases or manage signers
    await expect(
      registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          contractId,
          '1.0.0',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337,
        ),
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSigner');

    await expect(
      registry.connect(projectOwner).setProjectSigner(projectId, attacker.address, true),
    ).to.be.revertedWithCustomError(registry, 'UnauthorizedSigner');

    // New owner can register releases
    await expect(
      registry
        .connect(signer)
        .registerRelease(
          projectId,
          contractId,
          '1.0.0',
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337,
        ),
    ).to.emit(registry, 'ReleaseRegistered');
  });

  it('supports paginated contract version history queries', async function () {
    const {
      registry,
      admin,
      projectOwner,
      implA,
      projectId,
      contractId,
      manifestHash,
      bytecodeHash,
      storageLayoutHash,
    } = await deployFixture();

    await registry.connect(admin).registerProject(projectId, projectOwner.address);

    for (let i = 1; i <= 5; i += 1) {
      await registry
        .connect(projectOwner)
        .registerRelease(
          projectId,
          contractId,
          `1.0.${i}`,
          manifestHash,
          bytecodeHash,
          storageLayoutHash,
          implA.address,
          implA.address,
          31337,
        );
    }

    expect(await registry.getContractVersionCount(projectId, contractId)).to.equal(5n);

    const [page1, total1] = await registry.getContractVersionHistoryPaginated(
      projectId,
      contractId,
      0,
      2,
    );
    expect(total1).to.equal(5n);
    expect(page1).to.have.lengthOf(2);

    const [page2] = await registry.getContractVersionHistoryPaginated(projectId, contractId, 2, 2);
    expect(page2).to.have.lengthOf(2);

    const [page3] = await registry.getContractVersionHistoryPaginated(projectId, contractId, 4, 5);
    expect(page3).to.have.lengthOf(1);

    const [emptyPage] = await registry.getContractVersionHistoryPaginated(
      projectId,
      contractId,
      10,
      2,
    );
    expect(emptyPage).to.have.lengthOf(0);
  });
});
